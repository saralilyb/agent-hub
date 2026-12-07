"""Exercise signed decisions after both mail clients disconnect."""

import asyncio
import base64
import hashlib
import json
import os
import re
import subprocess
import sys

import httpx2
import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from test_e2e import ROOT, _client, _free_port, _text, _wait_port

sys.path.insert(0, str(ROOT))
from approvals import ApprovalQueue, decision_bytes  # noqa: E402
from hub import Audit  # noqa: E402


def test_signed_mail_decisions(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    pub = tmp_path / "test-public.pem"
    pub.write_bytes(key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    port, upstream = _free_port(), _free_port()
    cfg = {"url": f"http://127.0.0.1:{port}/mcp"}
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "tests/mail_pilot.py"),
         str(tmp_path), str(port), str(upstream), "--public-key", str(pub)],
        env={**os.environ, "FASTMCP_CHECK_FOR_UPDATES": "off"},
    )
    msg = {"to": "pilot@example.test", "subject": "pilot", "body": "private"}

    def signed(agent, identifier, tool, args, action):
        canonical = json.dumps(
            {"agent": agent, "tool": tool, "arguments": args},
            separators=(",", ":"), sort_keys=True,
        ).encode()
        digest = hashlib.sha256(canonical).hexdigest()
        fields = [f"agent-hub/pilot/v1/{action}", identifier, digest]
        payload = b"".join(len(x).to_bytes(4, "big") + x.encode()
                           for x in fields)
        sig = key.sign(payload, ec.ECDSA(hashes.SHA256()))
        return {"id": identifier, "digest": digest, "action": action,
                "signature": base64.b64encode(sig).decode()}

    async def run():
        tokens = {n: (tmp_path / (n + ".token")).read_text()
                  for n in ("codex", "hermes")}
        async with _client(cfg, tokens["codex"]) as c:
            assert {t.name for t in await c.list_tools()} == {
                "mail_read", "mail_draft", "mail_send", "mail_trash",
            }
            await c.call_tool("mail_draft", msg)
            pending = await c.call_tool("mail_send", msg, raise_on_error=False)
            assert pending.is_error
            send_id = re.search(r"[0-9a-f]{32}", _text(pending)).group()
            again = await c.call_tool("mail_send", msg, raise_on_error=False)
            assert send_id in _text(again)
        async with _client(cfg, tokens["hermes"]) as c:
            before = json.loads(_text(await c.call_tool("mail_read", {})))
            assert before == {"drafts": [msg], "sent": [], "trash": []}
            trash = await c.call_tool("mail_trash", {"draft_index": 0},
                                      raise_on_error=False)
            trash_id = re.search(r"[0-9a-f]{32}", _text(trash)).group()

        endpoint = f"http://127.0.0.1:{port}/approvals/decision"
        async with httpx2.AsyncClient() as http:
            deny = signed("hermes", trash_id, "mail_trash", {"draft_index": 0},
                          "deny")
            assert (await http.post(endpoint, json=deny)).json() == {
                "outcome": "denied",
            }
            forged = {**deny, "action": "approve"}
            assert (await http.post(endpoint, json=forged)).status_code == 403
            changed = signed("codex", send_id, "mail_send",
                             {**msg, "to": "changed@example.test"}, "approve")
            assert (await http.post(endpoint, json=changed)).status_code == 403
            valid = signed("codex", send_id, "mail_send", msg, "approve")
            responses = await asyncio.gather(
                http.post(endpoint, json=valid), http.post(endpoint, json=valid)
            )
            assert sorted(r.status_code for r in responses) == [200, 403]
        async with _client(cfg, tokens["hermes"]) as c:
            after = json.loads(_text(await c.call_tool("mail_read", {})))
            assert after == {"drafts": [msg], "sent": [msg], "trash": []}
        log = (tmp_path / "audit.jsonl").read_text()
        assert msg["to"] not in log and msg["body"] not in log
        events = [json.loads(line) for line in log.splitlines()]
        assert [e["decision"] for e in events
                if e.get("request_id") == send_id] == [
                    "pending", "approved", "dispatching", "succeeded",
                ]

    try:
        _wait_port(port, proc)
        _wait_port(upstream, proc)
        asyncio.run(run())
    finally:
        proc.terminate()
        proc.wait(timeout=15)


def test_expired_request_and_ambiguous_dispatch(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    attempts = []
    now = 0

    async def lost_response(tool, args):
        attempts.append((tool, args))
        raise ConnectionError("disconnected after write")

    audit = Audit(tmp_path / "audit.jsonl")
    queue = ApprovalQueue({"mail_send"}, key.public_key(), lost_response,
                          clock=lambda: now)

    def submit():
        identifier = queue.request(audit, "codex", "mail_send", {})
        digest = queue.pending[identifier].digest
        signature = key.sign(decision_bytes(identifier, digest, "approve"),
                             ec.ECDSA(hashes.SHA256()))
        return identifier, digest, "approve", signature

    def decide(signed):
        return asyncio.run(queue.decide(
            audit, lambda agent, tool: True, *signed,
        ))

    expired = submit()
    now = 900
    with pytest.raises(ValueError, match="unavailable"):
        decide(expired)
    assert attempts == []

    valid = submit()
    assert decide(valid) == "unknown"
    with pytest.raises(ValueError, match="unavailable"):
        decide(valid)
    assert attempts == [("mail_send", {})]
    assert audit.tail(1)[0]["decision"] == "unknown"
