"""Signed device API shared by the mailbox pilot and configured hub."""

import asyncio
import base64
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import time
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.applications import Starlette
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from approvals import signed_fields

DEVICE_ROLES = ("phone", "watch")
DEVICE_OPS = {"enroll", "pending", "approve", "deny", "push-token"}
CONTROL_SOCKET = "control.sock"
CONTROL_TOKEN = re.compile(r"[A-Za-z0-9._-]+")
MAX_TICKET_FAILURES = 5


class RejectedDeviceRequest(ValueError):
    """A rejection with a fixed reason safe to include in the audit."""


def audit_rejection(audit, op, reason):
    if audit is not None:
        method = "device/" + (op if op in DEVICE_OPS else "unknown")
        audit.write(method=method, decision="deny", reason=reason)


def _http_origin(value):
    try:
        url = urlsplit(value)
        port = url.port
    except ValueError:
        return None
    if (url.scheme not in ("http", "https") or not url.hostname
            or url.username is not None or url.path or "?" in value
            or "#" in value):
        return None
    if port is None:
        port = 443 if url.scheme == "https" else 80
    return url.scheme, url.hostname, port


class DeviceHostGuard:
    """Allow the configured hosts and compare browser origins exactly."""

    def __init__(self, app, *, host, external_url=None, audit=None):
        self.app = app
        self.audit = audit
        self.hosts = {"localhost", "127.0.0.1", "::1", host.lower()}
        self.external_origin = _http_origin(external_url or "")
        if self.external_origin:
            self.hosts.add(self.external_origin[1])

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            prefix, _, op = scope["path"].rpartition("/")
            headers = Headers(scope=scope)
            host = headers.get("host", "")
            request_origin = _http_origin(f"{scope['scheme']}://{host}")
            if request_origin is None or request_origin[1] not in self.hosts:
                if prefix == "/approvals":
                    audit_rejection(self.audit, op, "forbidden_host")
                response = PlainTextResponse("Misdirected Request", 421)
                await response(scope, receive, send)
                return
            if "origin" in headers:
                origin = _http_origin(headers["origin"])
                if origin is None or origin not in (request_origin,
                                                    self.external_origin):
                    if prefix == "/approvals":
                        audit_rejection(self.audit, op, "forbidden_origin")
                    response = PlainTextResponse("Forbidden Origin", 403)
                    await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)


def public_key(encoded):
    key = serialization.load_der_public_key(
        base64.b64decode(encoded, validate=True))
    if (not isinstance(key, ec.EllipticCurvePublicKey)
            or not isinstance(key.curve, ec.SECP256R1)):
        raise ValueError("expected P-256")
    return key


def verify(encoded, signature, payload):
    key = public_key(encoded)
    key.verify(base64.b64decode(signature, validate=True), payload,
               ec.ECDSA(hashes.SHA256()))
    return key


def key_fingerprint(encoded):
    short = hashlib.sha256(base64.b64decode(encoded, validate=True)).hexdigest()
    return "-".join(short[i:i + 4] for i in range(0, 16, 4))


def save_private(path, value):
    tmp = path.with_name(path.name + "." + secrets.token_hex(8))
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


class DeviceRegistry:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / "devices.json"
        self.devices = json.loads(self.path.read_text()) if (
            self.path.exists()) else {}
        self.nonces = {}

    def fingerprints(self):
        return {
            role: {purpose: key_fingerprint(device[purpose])
                   for purpose in ("read", "approve")}
            for role, device in sorted(self.devices.items())
        }

    def revoke(self, role):
        if role not in self.devices:
            raise ValueError(f"{role} is not enrolled")
        updated = self.devices.copy()
        del updated[role]
        save_private(self.path, updated)
        self.devices = updated
        self.nonces = {key: expiry for key, expiry in self.nonces.items()
                       if key[0] != role}

    def enroll(self, data):
        role = data["role"]
        if role not in DEVICE_ROLES or role in self.devices:
            raise RejectedDeviceRequest("device_unavailable")
        ticket_path = self.directory / (role + ".ticket")
        attempts_path = self.directory / (role + ".attempts")
        try:
            ticket = json.loads(ticket_path.read_text())
        except FileNotFoundError:
            raise RejectedDeviceRequest("no_pairing_ticket") from None
        if ticket["expires"] <= time.time():
            raise RejectedDeviceRequest("pairing_expired")
        try:
            attempts = json.loads(attempts_path.read_text())
        except FileNotFoundError:
            attempts = {}
        # A replacement ticket has its own allowance. Keep the counter in a
        # separate file so it cannot overwrite a concurrently issued ticket.
        failures = (attempts["failures"]
                    if attempts.get("hash") == ticket["hash"] else 0)
        if failures >= MAX_TICKET_FAILURES:
            raise RejectedDeviceRequest("pairing_locked")
        try:
            code, read, approve = data["code"], data["read"], data["approve"]
            digest = hashlib.sha256(code.encode("ascii")).hexdigest()
            if not hmac.compare_digest(ticket["hash"], digest):
                raise RejectedDeviceRequest("incorrect_pairing_code")
            payload = signed_fields("enroll", role, code, read, approve)
            reader = verify(read, data["readSig"], payload)
            approver = verify(approve, data["approveSig"], payload)
            if reader.public_numbers() == approver.public_numbers():
                raise RejectedDeviceRequest("duplicate_device_keys")
        except REQUEST_ERRORS:
            save_private(attempts_path, {"hash": ticket["hash"],
                                         "failures": failures + 1})
            raise
        # Consume the ticket first so a crash cannot leave a credential
        # usable after this device has been enrolled and later revoked.
        ticket_path.unlink()
        attempts_path.unlink(missing_ok=True)
        updated = {**self.devices, role: {"read": read, "approve": approve}}
        save_private(self.path, updated)
        self.devices = updated
        return {"device": role}

    def set_push(self, token):
        if "phone" not in self.devices:
            return False
        phone = dict(self.devices["phone"])
        if token is None:
            phone.pop("push", None)
        else:
            phone["push"] = {"token": token, "updated": time.time_ns() // 10**6}
        updated = {**self.devices, "phone": phone}
        save_private(self.path, updated)
        self.devices = updated
        return True

    def authenticate(self, op, data):
        role, stamp, nonce = data["role"], data["time"], data["nonce"]
        now = time.time()
        if role not in DEVICE_ROLES or role not in self.devices:
            raise RejectedDeviceRequest("device_unavailable")
        if abs(now - int(stamp)) > 60 or len(nonce) != 32:
            raise RejectedDeviceRequest("stale_request")
        args = [role, stamp, nonce]
        if op in ("approve", "deny"):
            args.extend([data["id"], data["digest"]])
        if op == "push-token":
            token = data["token"]
            if role != "phone" or not re.fullmatch(r"(?:[0-9a-f]{2}){1,512}",
                                                   token):
                raise RejectedDeviceRequest("invalid_push_registration")
            args.append(token)
        key = self.devices[role]["approve" if op == "approve" else "read"]
        verify(key, data["signature"], signed_fields(op, *args))
        self.nonces = {k: v for k, v in self.nonces.items() if v >= now}
        if (role, nonce) in self.nonces:
            raise RejectedDeviceRequest("used_nonce")
        self.nonces[role, nonce] = int(stamp) + 60
        return role


REQUEST_ERRORS = (
    KeyError, TypeError, ValueError, InvalidSignature, UnsupportedAlgorithm,
    FileNotFoundError, AttributeError, OverflowError, RecursionError,
)


def device_app(registry, queue, policy):
    audit = policy.audit if policy is not None else None

    def reject(op, reason, status=403, error="request rejected", **kwargs):
        audit_rejection(audit, op, reason)
        return JSONResponse({"error": error}, status, **kwargs)

    async def handle(req):
        op = req.path_params["op"]
        if op not in DEVICE_OPS:
            return reject(op, "unknown_operation", 404, "unknown operation")
        if req.method != "POST":
            return reject(op, "invalid_method", 405, "Method Not Allowed",
                          headers={"Allow": "POST"})
        try:
            body = bytearray()
            async for chunk in req.stream():
                if len(body) + len(chunk) > 8192:
                    return reject(op, "body_too_large", 413, "too large")
                body.extend(chunk)
            data = json.loads(body)
            if not isinstance(data, dict):
                raise RejectedDeviceRequest("invalid_body")
            if op == "enroll":
                result = registry.enroll(data)
                policy.audit.write(method="device/enroll", decision="enrolled",
                                   device=data["role"])
            else:
                role = registry.authenticate(op, data)
                if op == "push-token":
                    if not registry.set_push(data["token"]):
                        raise RejectedDeviceRequest("device_unavailable")
                    policy.audit.write(method="device/push-token",
                                       decision="registered", device=role)
                    result = {"registered": True}
                elif op == "pending":
                    queue.expire(policy.audit)
                    result = {"pending": [
                        {"id": key, "digest": p.digest,
                         "call": base64.b64encode(p.call).decode()}
                        for key, p in queue.pending.items()
                    ]}
                else:
                    outcome = await queue.consume_verified(
                        policy.audit, policy.approval_allowed, data["id"],
                        data["digest"], op, role,
                    )
                    result = {"outcome": outcome}
        except RejectedDeviceRequest as exc:
            return reject(op, str(exc))
        except json.JSONDecodeError:
            return reject(op, "invalid_json")
        except RecursionError:
            return reject(op, "nested_json")
        except UnsupportedAlgorithm:
            return reject(op, "unsupported_key_algorithm")
        except InvalidSignature:
            return reject(op, "invalid_signature")
        except REQUEST_ERRORS:
            return reject(op, "invalid_request")
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    class Endpoint:
        # An ASGI endpoint lets us audit method rejection inside the handler.
        async def __call__(self, scope, receive, send):
            response = await handle(Request(scope, receive))
            await response(scope, receive, send)

    return Starlette(routes=[Route("/approvals/{op}", Endpoint())])


@contextmanager
def registry_lock(directory):
    """Serialize offline access against the live registry and its socket."""
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError("the approvals device directory must be private "
                             "and owned by the current user")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError(
                "the device registry is busy and its control socket is "
                "unavailable"
            ) from None
        yield
    finally:
        os.close(fd)


def control_token(value):
    if not CONTROL_TOKEN.fullmatch(value):
        raise ValueError("expected an ASCII agent or grant ID")
    return value


def _control_command(registry, command, policy=None):
    fields = command.split(" ")
    if fields[0] in ("grants", "agents"):
        if policy is None:
            raise ValueError("the hub is not running")
        match fields:
            case ["grants", "list"]:
                grants = policy.active_grants()
                for grant in grants:
                    del grant["expires_at"]
                return grants
            case ["grants", "revoke", agent, *ids] if len(ids) <= 1:
                return policy.revoke_grants(control_token(agent),
                                            *map(control_token, ids))
            case ["agents", "cutoff", agent]:
                policy.cutoff(control_token(agent))
                return None
        raise ValueError("unknown grant or agent command")
    if command == "list":
        return registry.fingerprints()
    action, _, role = command.partition(" ")
    if action != "revoke" or role not in DEVICE_ROLES:
        raise ValueError("unknown device command")
    registry.revoke(role)
    return None


@asynccontextmanager
async def device_control(registry, policy):
    async def handle(reader, writer):
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=2)
            if raw.endswith(b"\n"):
                try:
                    reply = {"result": _control_command(
                        registry, raw[:-1].decode("ascii"), policy)}
                except ValueError as exc:
                    reply = {"error": str(exc)}
                except (OSError, KeyError):
                    reply = {"error": "could not complete the control command"}
                writer.write(json.dumps(reply).encode() + b"\n")
                await writer.drain()
        except (TimeoutError, ValueError, ConnectionError):
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    path = registry.directory / CONTROL_SOCKET
    if path.is_socket():
        path.unlink()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))
        try:
            path.chmod(0o600)
            listener.listen()
            server = await asyncio.start_unix_server(handle, sock=listener,
                                                     limit=8192)
            async with server:
                yield
        finally:
            path.unlink(missing_ok=True)


def device_command(directory, command, *, hub_running):
    def offline():
        if hub_running():
            raise ValueError("the running hub has no device control socket "
                             "available")
        if command == "grants list":
            return []
        if command.startswith(("grants ", "agents ")):
            raise ValueError("the hub is not running")
        with registry_lock(directory):
            return _control_command(DeviceRegistry(directory), command)

    if directory is None:
        return offline()
    path = directory / CONTROL_SOCKET
    if not path.exists():
        return offline()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        try:
            client.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError):
            return offline()
        client.sendall(command.encode("ascii") + b"\n")
        with client.makefile("rb") as stream:
            response = json.loads(stream.readline())
    if "error" in response:
        raise ValueError(response["error"])
    return response["result"]
