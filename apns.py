"""Sandbox APNs alerts for new approval requests."""

import asyncio
import base64
import json
import re
import subprocess
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

DEFAULT_KEY_READER = "/usr/local/bin/op"


def b64url(value):
    return base64.urlsafe_b64encode(value).rstrip(b"=")


class PilotPush:
    def __init__(self, directory, registry, audit, queue, *,
                 key_reader=DEFAULT_KEY_READER,
                 alert_body="Review the pending dummy-mail action."):
        self.config_path = Path(directory) / "apns.json"
        self.registry = registry
        self.audit = audit
        self.queue = queue
        self.key_reader = key_reader
        self.alert_body = alert_body
        self.tasks = set()
        self.signing_lock = asyncio.Lock()
        self.jwt = None
        self.jwt_config = None
        self.refresh_at = 0

    def notify(self, identifier, pending):
        task = asyncio.create_task(self.send(identifier, pending))
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def sign(self, config):
        ref = config["signing_key_ref"]
        if not ref.startswith("op://"):
            raise ValueError("expected a 1Password reference")
        for name in ("team_id", "key_id"):
            if not re.fullmatch("[A-Z0-9]{10}", config[name]):
                raise ValueError("invalid APNs identifier")
        raw = subprocess.run([self.key_reader, "read", ref],
                             capture_output=True, check=True, timeout=30).stdout
        key = serialization.load_pem_private_key(raw.strip(), password=None)
        if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(
                key.curve, ec.SECP256R1):
            raise ValueError("expected an APNs P-256 key")
        header = {"alg": "ES256", "kid": config["key_id"]}
        claims = {"iss": config["team_id"], "iat": int(time.time())}
        signed = b".".join(b64url(json.dumps(v).encode())
                           for v in (header, claims))
        r, s = utils.decode_dss_signature(
            key.sign(signed, ec.ECDSA(hashes.SHA256())))
        return (signed + b"." + b64url(
            r.to_bytes(32, "big") + s.to_bytes(32, "big"))).decode("ascii")

    async def credentials(self, config):
        async with self.signing_lock:
            if self.jwt_config != config or time.monotonic() >= self.refresh_at:
                self.jwt = await asyncio.to_thread(self.sign, config)
                self.jwt_config = config
                self.refresh_at = time.monotonic() + 45 * 60
            return self.jwt

    @staticmethod
    def post(token, jwt, topic, identifier, expiry, payload):
        # Pass provider credentials and device tokens through stdin. curl's
        # arguments, error messages and the audit never contain either.
        options = [
            ("url", "https://api.sandbox.push.apple.com/3/device/" + token),
            ("header", "authorization: bearer " + jwt),
            ("header", "apns-topic: " + topic),
            ("header", "apns-push-type: alert"),
            ("header", "apns-priority: 10"),
            ("header", "apns-expiration: " + str(expiry)),
            ("header", "apns-collapse-id: " + identifier),
            ("header", "content-type: application/json"),
            ("data-binary", json.dumps(payload)),
        ]
        config = "".join(f"{k} = {json.dumps(v)}\n" for k, v in options)
        reply = subprocess.run(
            ["/usr/bin/curl", "-q", "--http2", "--silent", "--noproxy", "*",
             "--max-time", "12", "--config", "-", "--write-out",
             "\\n%{http_code} %{http_version}"], input=config, text=True,
            capture_output=True, check=True, timeout=15)
        body, status = reply.stdout.rsplit("\n", 1)
        code, version = status.split()
        if version != "2":
            raise ValueError("APNs requires HTTP/2")
        return int(code), json.loads(body) if body else {}

    async def send(self, identifier, pending):
        outcome = "unconfigured"
        details = {}
        try:
            target = self.registry.devices.get("phone", {}).get("push")
            if not target:
                outcome = "no_device_token"
                return
            if not self.config_path.exists():
                return
            outcome = "provider_configuration_error"
            config = json.loads(self.config_path.read_text())
            topic = config["topic"]
            if not re.fullmatch(r"[a-zA-Z0-9.-]+", topic):
                raise ValueError("invalid APNs topic")
            jwt = await self.credentials(config)
            if self.registry.devices.get("phone", {}).get("push") is not target:
                outcome = "device_token_changed"
                return
            ttl = int(pending.deadline - self.queue.clock())
            if ttl < 1 or self.queue.pending.get(identifier) is not pending:
                outcome = "no_longer_pending"
                return
            call = json.loads(pending.call)
            payload = {"aps": {"alert": {
                "title": f"{call['agent']} · {call['tool']}",
                "body": self.alert_body,
            }, "category": "MAIL_DECISION", "sound": "default"},
                "id": identifier, "digest": pending.digest}
            outcome = "transport_error"
            code, body = await asyncio.to_thread(
                self.post, target["token"], jwt, topic, identifier,
                int(time.time()) + ttl, payload)
            details["status"] = code
            outcome = "accepted" if code == 200 else "rejected"
            reason = body.get("reason", "")
            if re.fullmatch("[A-Za-z]{1,64}", reason):
                details["reason"] = reason
            invalid = reason == "BadDeviceToken" or (
                code == 410 and body.get("timestamp", 0) >= target["updated"])
            phone = self.registry.devices.get("phone", {})
            if invalid and phone.get("push") is target:
                self.registry.set_push(None)
        except (OSError, ValueError, KeyError, TypeError,
                subprocess.SubprocessError):
            pass  # Audit only the stage; provider errors can contain secrets.
        finally:
            self.audit.write(method="apns", decision=outcome,
                             request_id=identifier, **details)
