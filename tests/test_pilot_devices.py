"""Exercise enrollment, signed review and both wrist decisions on the API."""

import base64
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from starlette.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pilot_devices  # noqa: E402
from approvals import ApprovalQueue, signed_fields  # noqa: E402
from hub import Audit  # noqa: E402
from pilot_devices import (  # noqa: E402
    DeviceHostGuard,
    DeviceRegistry,
    device_app,
    key_fingerprint,
    save_private,
)


def encoded(key):
    return base64.b64encode(key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo)).decode()


def sign(key, op, *fields):
    return base64.b64encode(key.sign(signed_fields(op, *fields),
                                     ec.ECDSA(hashes.SHA256()))).decode()


def test_device_guard_checks_ipv6_external_origins_exactly(tmp_path):
    app = device_app(DeviceRegistry(tmp_path), None, None)
    app.add_middleware(DeviceHostGuard, host="127.0.0.1",
                       external_url="https://[2001:db8::a]:8443")
    with TestClient(app) as client:
        host = "[2001:db8::a]:8443"
        response = client.post("/approvals/enroll", json={}, headers={
            "host": host, "origin": "https://" + host,
        })
        assert response.json() == {"error": "request rejected"}
        response = client.post("/approvals/enroll", json={}, headers={
            "host": host, "origin": "https://a:8443",
        })
        assert response.status_code == 403
        assert response.text == "Forbidden Origin"
        assert client.post("/approvals/enroll").status_code == 421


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

        for action in ("approve", "deny"):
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
                ("denied", "watch"), ("approved", "watch"),
            ]


def test_invitation_pins_a_tls_server_certificate(tmp_path):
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


def test_enrollment_lockout_persists_and_new_tickets_work(tmp_path):
    audit = Audit(tmp_path / "audit.jsonl")
    policy = SimpleNamespace(audit=audit)
    reader, approver = (ec.generate_private_key(ec.SECP256R1())
                        for _ in range(2))
    read, approve = map(encoded, (reader, approver))

    def ticket(code):
        save_private(tmp_path / "phone.ticket", {
            "hash": hashlib.sha256(code.encode()).hexdigest(),
            "expires": time.time() + 300,
        })
        fields = ("phone", code, read, approve)
        return dict(role="phone", code=code, read=read, approve=approve,
                    readSig=sign(reader, "enroll", *fields),
                    approveSig=sign(approver, "enroll", *fields))

    original_code = secrets.token_hex(24)
    data = ticket(original_code)
    url = "/approvals/enroll"
    with TestClient(device_app(DeviceRegistry(tmp_path), None, policy)) as c:
        for _ in range(4):
            response = c.post(url, json={**data, "code": "wrong"})
            assert response.status_code == 403
    with TestClient(device_app(DeviceRegistry(tmp_path), None, policy)) as c:
        invalid = {**data, "approveSig": data["readSig"]}
        assert c.post(url, json=invalid).status_code == 403
        assert c.post(url, json=data).status_code == 403
        assert audit.tail(1)[0]["reason"] == "pairing_locked"
        replacement_code = secrets.token_hex(24)
        assert c.post(url, json=ticket(replacement_code)).status_code == 200
    assert (tmp_path / "phone.attempts").exists() is False
    assert (tmp_path / "phone.ticket").exists() is False
    log = (tmp_path / "audit.jsonl").read_text()
    assert original_code not in log and replacement_code not in log
    assert data["readSig"] not in log and "wrong" not in log


@pytest.mark.parametrize(("payload", "status", "reason"), [
    (b"{", 403, "invalid_json"),
    (b"x" * 8193, 413, "body_too_large"),
])
def test_device_rejects_and_audits_invalid_bodies(
        tmp_path, payload, status, reason):
    audit = Audit(tmp_path / "audit.jsonl")
    policy = SimpleNamespace(audit=audit)
    with TestClient(device_app(DeviceRegistry(tmp_path), None, policy)) as c:
        response = c.post("/approvals/pending", content=payload)
    assert response.status_code == status
    assert {k: v for k, v in audit.tail(1)[0].items() if k != "ts"} == {
        "method": "device/pending", "decision": "deny", "reason": reason,
    }


def test_device_rejects_decoder_recursion(tmp_path, monkeypatch):
    def too_deep(_):
        raise RecursionError("decoder nesting limit")

    audit = Audit(tmp_path / "audit.jsonl")
    policy = SimpleNamespace(audit=audit)
    decoder = SimpleNamespace(loads=too_deep,
                              JSONDecodeError=json.JSONDecodeError)
    monkeypatch.setattr(pilot_devices, "json", decoder)
    with TestClient(device_app(DeviceRegistry(tmp_path), None, policy)) as c:
        response = c.post("/approvals/pending", content=b"[[[]]]")
        assert response.status_code == 403
    assert audit.tail(1)[0]["reason"] == "nested_json"


def test_device_rejects_unsupported_algorithm(tmp_path, monkeypatch):
    audit = Audit(tmp_path / "audit.jsonl")
    policy = SimpleNamespace(audit=audit)
    registry = DeviceRegistry(tmp_path)
    registry.devices["watch"] = {"read": "untrusted"}

    def unsupported(*_):
        raise UnsupportedAlgorithm("sensitive diagnostic")

    monkeypatch.setattr(pilot_devices, "verify", unsupported)
    body = dict(role="watch", time=str(int(time.time())), nonce="a" * 32,
                signature="untrusted")
    with TestClient(device_app(registry, None, policy)) as c:
        assert c.post("/approvals/pending", json=body).status_code == 403
    assert audit.tail(1)[0]["reason"] == "unsupported_key_algorithm"
    assert "sensitive diagnostic" not in (tmp_path / "audit.jsonl").read_text()


def test_revoke_phone_prevents_stale_token_update(tmp_path):
    registry = DeviceRegistry(tmp_path)
    registry.devices["phone"] = {"read": "old", "approve": "old"}
    assert registry.set_push("ab" * 32)
    registry.nonces["phone", "nonce"] = time.time()
    registry.revoke("phone")
    assert not registry.set_push(None)
    assert not registry.set_push("cd" * 32)
    assert registry.nonces == registry.devices == {}
    assert DeviceRegistry(tmp_path).devices == {}


def test_spki_fingerprint():
    key = ec.derive_private_key(1, ec.SECP256R1())
    assert key_fingerprint(encoded(key)) == "5cd2-52fb-0ce8-9324"
