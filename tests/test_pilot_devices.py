"""Exercise enrollment, signed review and both wrist decisions on the API."""

import base64
import hashlib
import secrets
import sys
import time
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from approvals import ApprovalQueue, signed_fields  # noqa: E402
from hub import Audit  # noqa: E402
from pilot_devices import DeviceRegistry, device_app, save_private  # noqa: E402


def encoded(key):
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def sign(key, op, *fields):
    return base64.b64encode(key.sign(signed_fields(op, *fields),
                                     ec.ECDSA(hashes.SHA256()))).decode()


def test_device_lifecycle(tmp_path):
    sent = []

    async def dispatch(tool, args):
        sent.append((tool, args))

    audit = Audit(tmp_path / "audit.jsonl")
    policy = SimpleNamespace(audit=audit, approval_allowed=lambda *_: True)
    queue = ApprovalQueue({"mail_send"}, None, dispatch)
    registry = DeviceRegistry(tmp_path)
    endpoint = "/approvals/"
    keys = {}
    with TestClient(device_app(registry, queue, policy)) as client:
        for role in ("phone", "watch"):
            keypair = [ec.generate_private_key(ec.SECP256R1())
                       for _ in range(2)]
            keys[role] = keypair
            reader, approver = map(encoded, keypair)
            code = secrets.token_hex(24)
            save_private(tmp_path / (role + ".ticket"), {
                "hash": hashlib.sha256(code.encode()).hexdigest(),
                "expires": int(time.time()) + 300,
            })
            fields = [role, code, reader, approver]
            data = dict(role=role, code=code, read=reader, approve=approver,
                        readSig=sign(keypair[0], "enroll", *fields),
                        approveSig=sign(keypair[1], "enroll", *fields))
            bad = {**data, "approveSig": data["readSig"]}
            assert client.post(endpoint + "enroll", json=bad).status_code == 403
            enroll = endpoint + "enroll"
            assert client.post(enroll, json=data).status_code == 200
            assert client.post(enroll, json=data).status_code == 403
        assert set(DeviceRegistry(tmp_path).devices) == {"phone", "watch"}
        assert client.get("/mcp").status_code == 404
        token = "01" * 32
        stamp, nonce = str(int(time.time())), secrets.token_hex(16)
        registration = dict(role="phone", time=stamp, nonce=nonce, token=token,
                            signature=sign(keys["phone"][0], "push-token",
                                           "phone", stamp, nonce, token))
        endpoint_token = endpoint + "push-token"
        wrong = {**registration, "token": "23" * 32}
        assert client.post(endpoint_token, json=wrong).status_code == 403
        assert client.post(endpoint_token, json=registration).status_code == 200
        assert client.post(endpoint_token, json=registration).status_code == 403
        registered = DeviceRegistry(tmp_path).devices["phone"]["push"]
        assert registered["token"] == token


        def signed_body(op, key, identifier=None, digest=None):
            now, nonce = str(int(time.time())), secrets.token_hex(16)
            data = {"role": "watch", "time": now, "nonce": nonce}
            fields = ["watch", now, nonce]
            if identifier:
                data.update(id=identifier, digest=digest)
                fields.extend([identifier, digest])
            data["signature"] = sign(key, op, *fields)
            return data

        for action in ("deny", "approve"):
            args = {"to": "pilot@example.test", "body": action}
            identifier = queue.request(audit, "codex", "mail_send", args)
            read = signed_body("pending", keys["watch"][0])
            response = client.post(endpoint + "pending", json=read)
            item, = response.json()["pending"]
            replay = client.post(endpoint + "pending", json=read)
            assert replay.status_code == 403
            digest = hashlib.sha256(base64.b64decode(item["call"])).hexdigest()
            assert (identifier, digest) == (item["id"], item["digest"])
            reader, approver = keys["watch"]
            signer = approver if action == "approve" else reader
            wrong = signed_body(action, keys["phone"][0], identifier, digest)
            assert client.post(endpoint + action, json=wrong).status_code == 403
            body = signed_body(action, signer, identifier, digest)
            response = client.post(endpoint + action, json=body)
            assert response.json()["outcome"] == (
                "succeeded" if action == "approve" else "denied")
            assert client.post(endpoint + action, json=body).status_code == 403
    assert sent == [("mail_send", {"to": "pilot@example.test",
                                   "body": "approve"})]
    assert [(e["decision"], e["device"]) for e in audit.tail(16)
            if e["decision"] in ("approved", "denied")] == [
                ("approved", "watch"), ("denied", "watch"),
            ]


def test_invitation_pins_a_tls_server_certificate(tmp_path):
    import json

    from cryptography import x509
    from cryptography.x509.oid import ExtendedKeyUsageOID
    from pilot_pair import invitation

    path = tmp_path / "pair.json"
    invitation(tmp_path, "127.0.0.1", path)
    cert = x509.load_pem_x509_certificate((tmp_path / "cert.pem").read_bytes())
    usage = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
    assert ExtendedKeyUsageOID.SERVER_AUTH in usage.value
    pin = cert.fingerprint(hashes.SHA256()).hex()
    assert json.loads(path.read_text())["pin"] == pin
    invitation(tmp_path, "127.0.0.1", path)
    assert json.loads(path.read_text())["pin"] == pin
