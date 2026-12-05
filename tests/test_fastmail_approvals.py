"""Exercise the live hub entry point against a local Fastmail substitute."""

import asyncio
import base64
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import time

import httpx2
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp import FastMCP
from pilot_pair import certificate
from test_e2e import ROOT, _client, _free_port, _sha, _text, _wait_port
from test_pilot_devices import encoded, sign


def test_fastmail_approval_service(tmp_path):
    upstream_port, hub_port, device_port = (_free_port() for _ in range(3))
    directory = tmp_path / "devices"
    directory.mkdir(mode=0o700)
    certificate(directory, "127.0.0.1")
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
device_dir = "devices"
agents = ["gated"]
""")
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

    async def run():
        endpoint = {"url": f"http://127.0.0.1:{hub_port}/mcp"}
        tls = ssl.create_default_context(cafile=str(directory / "cert.pem"))
        async with (
            _client(endpoint, gated) as agent,
            _client(endpoint, other) as unscoped,
            httpx2.AsyncClient(verify=tls) as device,
        ):

            async def post(op, key, fields=()):
                stamp, nonce = str(int(time.time())), secrets.token_hex(16)
                data = dict(role="watch", time=stamp, nonce=nonce)
                data.update(zip(("id", "digest"), fields, strict=False))
                data["signature"] = sign(
                    key, op, "watch", stamp, nonce, *fields
                )
                result = await device.post(
                    f"https://127.0.0.1:{device_port}/approvals/{op}", json=data
                )
                return result.raise_for_status().json()

            async def deleted(identifier):
                state = await agent.call_tool(
                    "fastmail_read_email", {"id": identifier}
                )
                return json.loads(_text(state))["deleted"]

            for action, message_id, signer in [
                ("deny", "a", reader),
                ("approve", "b", approver),
                ("approve", "partial", approver),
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
            await unscoped.call_tool("fastmail_delete_email", {"ids": ["c"]})
            assert await deleted("c")

    try:
        _wait_port(upstream_port, upstream)
        _wait_port(device_port, server)
        _wait_port(hub_port, server)
        asyncio.run(run())
    finally:
        for process in (server, upstream):
            if process.poll() is None:
                process.terminate()
        for process in (server, upstream):
            process.wait(timeout=10)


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
