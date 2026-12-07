"""Exercise APNs without provider credentials or sending a live alert."""

import asyncio
import base64
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from apns import PilotPush  # noqa: E402
from approvals import ApprovalQueue  # noqa: E402
from hub import Audit  # noqa: E402
from pilot_devices import DeviceRegistry  # noqa: E402


def test_new_request_only_and_invalid_token(tmp_path, monkeypatch):
    audit = Audit(tmp_path / "audit.jsonl")
    registry = DeviceRegistry(tmp_path)
    registry.devices["phone"] = {}
    registry.set_push("ab" * 32)
    queue = ApprovalQueue({"mail_send"}, None, None)
    config = {"topic": "org.example.pilot", "signing_key_ref": "op://v/i/f",
              "team_id": "A" * 10, "key_id": "B" * 10}
    (tmp_path / "apns.json").write_text(json.dumps(config))
    reader = str(tmp_path / "key-reader")
    push = PilotPush(tmp_path, registry, audit, queue, key_reader=reader)
    queue.on_pending = push.notify
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM,
                            serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    calls = []

    def invoke(argv, **kw):
        if argv[0] == reader:
            calls.append("sign")
            return SimpleNamespace(stdout=pem)
        assert "ab" * 32 not in str(argv)
        opts = [line.split(" = ", 1) for line in kw["input"].splitlines()]
        parsed = [(k, json.loads(v)) for k, v in opts]
        payload = json.loads(dict(parsed)["data-binary"])
        assert "test-private" not in json.dumps(payload)
        assert payload["aps"]["category"] == "MAIL_DECISION"
        assert payload["aps"]["alert"]["body"] == (
            "Review the pending approval request.")
        assert payload["digest"] == queue.pending[payload["id"]].digest
        headers = [v for k, v in parsed if k == "header"]
        assert "apns-topic: org.example.pilot" in headers
        assert "apns-collapse-id: " + payload["id"] in headers
        jwt = next(v.split()[-1] for v in headers if v.startswith("auth"))
        header, claims, sig = jwt.split(".")
        raw = base64.urlsafe_b64decode(sig + "==")
        der = utils.encode_dss_signature(int.from_bytes(raw[:32], "big"),
                                         int.from_bytes(raw[32:], "big"))
        key.public_key().verify(der, (header + "." + claims).encode(),
                                ec.ECDSA(hashes.SHA256()))
        calls.append("post")
        response = ('{"reason":"BadDeviceToken"}\n400 2'
                    if len(calls) == 3 else "\n200 2")
        return SimpleNamespace(stdout=response)

    monkeypatch.setattr(subprocess, "run", invoke)

    async def exercise():
        args = {"body": "test-private"}
        one = queue.request(audit, "codex", "mail_send", args)
        assert one == queue.request(audit, "codex", "mail_send", args)
        await asyncio.gather(*push.tasks)
        two = queue.request(audit, "hermes", "mail_send", args)
        await asyncio.gather(*push.tasks)
        assert set(queue.pending) == {one, two}
    asyncio.run(exercise())
    assert calls == ["sign", "post", "post"]
    assert "push" not in DeviceRegistry(tmp_path).devices["phone"]
    events = reversed(audit.tail(16))
    decisions = [e["decision"] for e in events if e["method"] == "apns"]
    assert decisions == ["accepted", "rejected"]
    assert "abababab" not in (tmp_path / "audit.jsonl").read_text()


def test_revocation_during_push_does_not_restore_phone(tmp_path):
    audit = Audit(tmp_path / "audit.jsonl")
    registry = DeviceRegistry(tmp_path)
    registry.devices["phone"] = {}
    registry.set_push("ab" * 32)
    queue = ApprovalQueue({"mail_send"}, None, None)
    (tmp_path / "apns.json").write_text(json.dumps({"topic": "org.example"}))
    push = PilotPush(tmp_path, registry, audit, queue)

    async def exercise():
        in_flight = asyncio.Event()
        finish = asyncio.Event()
        loop = asyncio.get_running_loop()

        async def credentials(_):
            return "jwt"

        def post(*_):
            loop.call_soon_threadsafe(in_flight.set)
            asyncio.run_coroutine_threadsafe(finish.wait(), loop).result(5)
            return 400, {"reason": "BadDeviceToken"}

        push.credentials = credentials
        push.post = post
        queue.on_pending = push.notify
        queue.request(audit, "a", "mail_send", {})
        await asyncio.wait_for(in_flight.wait(), timeout=5)
        registry.revoke("phone")
        finish.set()
        await asyncio.gather(*push.tasks)

    asyncio.run(exercise())
    assert registry.devices == DeviceRegistry(tmp_path).devices == {}
