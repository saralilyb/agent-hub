"""Exercise the live hub entry point against a local Fastmail substitute."""

import asyncio
import base64
import json
import os
import re
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from hashlib import sha256
from pathlib import Path

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp import FastMCP
from pilot_pair import certificate
from test_e2e import ROOT, _client, _free_port, _sha, _text, _wait_port
from test_pilot_devices import encoded, sign


@pytest.fixture
def directory():
    # Darwin limits Unix socket paths to 103 bytes.
    with tempfile.TemporaryDirectory(prefix="hub-devices-", dir="/tmp") as tmp:
        yield Path(tmp)


@pytest.mark.parametrize("use_tls", [True, False], ids=["tls", "proxy"])
def test_fastmail_approval_service(tmp_path, directory, use_tls):
    upstream_port, hub_port, device_port = (_free_port() for _ in range(3))
    if use_tls:
        certificate(directory, "127.0.0.1")
    external_host = "approvals.example.test:8443"
    external_origin = f"https://{external_host}"
    reader, approver = (
        ec.generate_private_key(ec.SECP256R1()) for _ in range(2)
    )
    (directory / "devices.json").write_text(
        json.dumps(
            {
                "watch": {
                    "read": encoded(reader),
                    "approve": encoded(approver),
                },
                "phone": {
                    "read": encoded(approver),
                    "approve": encoded(reader),
                },
            }
        )
    )
    gated, other = secrets.token_hex(32), secrets.token_hex(32)
    config = tmp_path / "hub.toml"
    config.write_text(f"""
[hub]
port = {hub_port}
state_dir = "state"
[upstreams.fastmail]
url = "http://127.0.0.1:{upstream_port}/mcp"
[groups.mail]
allow = ["fastmail_read_email", "fastmail_delete_email"]
[agents.gated]
token_sha256 = "{_sha(gated)}"
groups = ["mail"]
[agents.other]
token_sha256 = "{_sha(other)}"
groups = ["mail"]
[approvals]
host = "127.0.0.1"
port = {device_port}
device_dir = {json.dumps(str(directory))}
""")
    if use_tls:
        with config.open("a") as stream:
            stream.write('agents = ["gated", "other"]\n')
    else:
        with config.open("a") as stream:
            stream.write(f'tls = false\nexternal_url = "{external_origin}"\n')
    env = {**os.environ, "FASTMCP_CHECK_FOR_UPDATES": "off"}
    upstream = subprocess.Popen(
        [sys.executable, __file__, str(upstream_port)],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    server = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "hub.py"),
            "serve",
            "--config",
            str(config),
        ],
        env=env,
    )

    def ctl(*args):
        return subprocess.run(
            [sys.executable, str(ROOT / "hub.py"), "devices", *args,
             "--config", str(config)],
            env=env, check=True, capture_output=True, text=True, timeout=10,
        ).stdout

    async def run():
        endpoint = {"url": f"http://127.0.0.1:{hub_port}/mcp"}
        scheme = "https" if use_tls else "http"
        base = f"{scheme}://127.0.0.1:{device_port}"
        verify = (ssl.create_default_context(cafile=str(directory / "cert.pem"))
                  if use_tls else True)
        async with (
            _client(endpoint, gated) as agent,
            _client(endpoint, other) as second,
            httpx2.AsyncClient(base_url=base, verify=verify) as device,
        ):
            if not use_tls:
                for host in (f"127.0.0.1:{device_port}", "localhost", "[::1]",
                             external_host.upper()):
                    response = await device.post("/approvals/enroll", json={},
                                                 headers={"host": host})
                    assert response.status_code == 403
                    assert response.json() == {"error": "request rejected"}
                response = await device.post("/approvals/pending", headers={
                    "host": "unexpected.example.test",
                    "x-forwarded-host": external_host,
                    "origin": external_origin,
                })
                assert response.status_code == 421
                response = await device.post("/approvals/enroll", json={},
                                             headers={
                    "host": external_host,
                    "origin": "https://unexpected.example.test",
                })
                assert response.status_code == 403
                assert response.text == "Forbidden Origin"
                device.headers.update({"host": external_host,
                                       "origin": external_origin})
            assert (await device.get("/mcp")).status_code == 404

            async def post(op, key, fields=(), *, status=200):
                stamp, nonce = str(int(time.time())), secrets.token_hex(16)
                data = dict(role="watch", time=stamp, nonce=nonce)
                data.update(zip(("id", "digest"), fields, strict=False))
                data["signature"] = sign(
                    key, op, "watch", stamp, nonce, *fields
                )
                result = await device.post(f"/approvals/{op}", json=data)
                assert result.status_code == status
                return result.json()

            async def deleted(identifier):
                state = await agent.call_tool(
                    "fastmail_read_email", {"id": identifier}
                )
                return json.loads(_text(state))["deleted"]

            for action, message_id, signer in [
                ("approve", "b", approver),
                ("approve", "partial", approver),
                ("deny", "a", reader),
            ]:
                result = await agent.call_tool(
                    "fastmail_delete_email",
                    {"ids": [message_id]},
                    raise_on_error=False,
                )
                assert result.is_error
                identifier = re.search(r"[0-9a-f]{32}", _text(result)).group()
                (item,) = (await post("pending", reader))["pending"]
                assert item["id"] == identifier and not await deleted(
                    message_id
                )
                review = json.loads(base64.b64decode(item["call"]))
                assert review["review"] == [
                    {"id": message_id, "subject": "Test"}
                ]
                response = await post(
                    action, signer, (identifier, item["digest"])
                )
                outcome = {
                    "a": "denied",
                    "b": "succeeded",
                    "partial": "unknown",
                }
                assert response["outcome"] == outcome[message_id]
                assert await deleted(message_id) == (message_id == "b")
            cooled = await agent.call_tool(
                "fastmail_delete_email", {"ids": ["c"]}, raise_on_error=False,
            )
            assert cooled.is_error and "cooldown" in _text(cooled)
            pending = await second.call_tool(
                "fastmail_delete_email", {"ids": ["c"]}, raise_on_error=False,
            )
            assert pending.is_error and "Approval pending" in _text(pending)
            assert not await deleted("c")
            item, = (await post("pending", reader))["pending"]
            assert item["id"] in _text(pending)
            for message_id in ["d", "e", "f"]:
                pending = await second.call_tool(
                    "fastmail_delete_email", {"ids": [message_id]},
                    raise_on_error=False,
                )
                assert pending.is_error and "Approval pending" in _text(pending)
            over_cap = await second.call_tool(
                "fastmail_delete_email", {"ids": ["g"]}, raise_on_error=False,
            )
            assert over_cap.is_error
            assert "full for this agent" in _text(over_cap)

            assert await asyncio.to_thread(ctl, "revoke", "watch") == (
                "Revoked watch.\n")
            assert server.poll() is None
            saved = json.loads((directory / "devices.json").read_text())
            assert set(saved) == {"phone"}
            assert "watch" not in await asyncio.to_thread(ctl, "list")
            await post("pending", reader, status=403)
            await post("approve", approver, (item["id"], item["digest"]),
                       status=403)
            assert not await deleted("c")

    try:
        _wait_port(upstream_port, upstream)
        _wait_port(device_port, server)
        _wait_port(hub_port, server)
        socket_mode = (directory / "control.sock").stat().st_mode
        assert stat.S_IMODE(socket_mode) == 0o600

        def fingerprint(key):
            value = sha256(base64.b64decode(encoded(key))).hexdigest()
            return "-".join(value[i:i + 4] for i in range(0, 16, 4))

        read, approve = map(fingerprint, (reader, approver))
        assert f"watch  read {read}  approve {approve}" in ctl("list")
        asyncio.run(run())
    finally:
        for process in (server, upstream):
            if process.poll() is None:
                process.terminate()
        for process in (server, upstream):
            process.wait(timeout=10)

    assert not (directory / "control.sock").exists()
    assert "phone" in ctl("list")
    assert ctl("revoke", "phone") == "Revoked phone.\n"
    assert ctl("list") == "No enrolled devices.\n"
    assert json.loads((directory / "devices.json").read_text()) == {}
    events = [json.loads(line) for line in (
        tmp_path / "state/audit.jsonl").read_text().splitlines()]
    assert any(event.get("method") == "device/approve"
               and event.get("decision") == "deny"
               and event.get("reason") == "device_unavailable"
               for event in events)


if __name__ == "__main__":
    fastmail = FastMCP("test-fastmail")
    deleted_ids = set()

    @fastmail.tool
    def read_email(id: str) -> dict:
        return {"id": id, "subject": "Test", "deleted": id in deleted_ids}

    @fastmail.tool
    def delete_email(ids: list[str]) -> dict:
        if ids == ["partial"]:
            return {"trashed": [], "notTrashed": ids}
        deleted_ids.update(ids)
        return {"trashed": ids}

    fastmail.run(
        transport="http",
        host="127.0.0.1",
        port=int(sys.argv[1]),
        show_banner=False,
    )
