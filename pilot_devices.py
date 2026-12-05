"""Device-only HTTPS application for the synthetic mailbox pilot."""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from approvals import signed_fields


def public_key(encoded):
    key = serialization.load_der_public_key(
        base64.b64decode(encoded, validate=True))
    if (not isinstance(key, ec.EllipticCurvePublicKey)
            or not isinstance(key.curve, ec.SECP256R1)):
        raise ValueError("expected P-256")
    return key


def verify(encoded, signature, payload):
    public_key(encoded).verify(base64.b64decode(signature, validate=True),
                               payload, ec.ECDSA(hashes.SHA256()))


def save_private(path, value):
    tmp = path.with_name(path.name + "." + secrets.token_hex(8))
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp, path)


class DeviceRegistry:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.path = self.directory / "devices.json"
        self.devices = json.loads(self.path.read_text()) if (
            self.path.exists()) else {}
        self.nonces = {}

    def enroll(self, data):
        role = data["role"]
        if role not in ("phone", "watch") or role in self.devices:
            raise ValueError("device unavailable")
        ticket_path = self.directory / (role + ".ticket")
        ticket = json.loads(ticket_path.read_text())
        digest = hashlib.sha256(data["code"].encode()).hexdigest()
        if (ticket["expires"] < time.time()
                or not hmac.compare_digest(ticket["hash"], digest)):
            raise ValueError("pairing expired or incorrect")
        read, approve = data["read"], data["approve"]
        if read == approve:
            raise ValueError("keys must be distinct")
        payload = signed_fields("enroll", role, data["code"], read, approve)
        verify(read, data["readSig"], payload)
        verify(approve, data["approveSig"], payload)
        updated = {**self.devices, role: {"read": read, "approve": approve}}
        save_private(self.path, updated)
        self.devices = updated
        ticket_path.unlink(missing_ok=True)
        return {"device": role}

    def set_push(self, token):
        phone = dict(self.devices["phone"])
        if token is None:
            phone.pop("push", None)
        else:
            phone["push"] = {"token": token, "updated": time.time_ns() // 10**6}
        updated = {**self.devices, "phone": phone}
        save_private(self.path, updated)
        self.devices = updated

    def authenticate(self, op, data):
        role, stamp, nonce = data["role"], data["time"], data["nonce"]
        now = time.time()
        if abs(now - int(stamp)) > 60 or len(nonce) != 32:
            raise ValueError("stale request")
        args = [role, stamp, nonce]
        if op in ("approve", "deny"):
            args.extend([data["id"], data["digest"]])
        if op == "push-token":
            token = data["token"]
            if role != "phone" or not re.fullmatch(r"(?:[0-9a-f]{2}){1,512}",
                                                   token):
                raise ValueError("invalid push registration")
            args.append(token)
        key = self.devices[role]["approve" if op == "approve" else "read"]
        verify(key, data["signature"], signed_fields(op, *args))
        self.nonces = {k: v for k, v in self.nonces.items() if v >= now}
        if (role, nonce) in self.nonces:
            raise ValueError("used nonce")
        self.nonces[role, nonce] = int(stamp) + 60
        return role


def device_app(registry, queue, policy):
    async def handle(req):
        op = req.path_params["op"]
        if op not in ("enroll", "pending", "approve", "deny", "push-token"):
            return JSONResponse({"error": "unknown operation"}, 404)
        try:
            body = bytearray()
            async for chunk in req.stream():
                if len(body) + len(chunk) > 8192:
                    return JSONResponse({"error": "too large"}, 413)
                body.extend(chunk)
            data = json.loads(body)
            if op == "enroll":
                result = registry.enroll(data)
                policy.audit.write(method="device/enroll", decision="enrolled",
                                   device=data["role"])
            else:
                role = registry.authenticate(op, data)
                if op == "push-token":
                    registry.set_push(data["token"])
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
        except (KeyError, TypeError, ValueError, InvalidSignature,
                FileNotFoundError, AttributeError, OverflowError):
            return JSONResponse({"error": "request rejected"}, 403)
        return JSONResponse(result, headers={"Cache-Control": "no-store"})

    return Starlette(routes=[Route("/approvals/{op}", handle,
                                   methods=["POST"])])
