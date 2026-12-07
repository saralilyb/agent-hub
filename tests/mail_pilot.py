"""Serve a loopback-only hub connected exclusively to an in-memory mailbox.

Run with the repository's Python: tests/mail_pilot.py DIRECTORY HUB_PORT
MAIL_PORT. DIRECTORY must be private. Stop the process to discard the mailbox.
Client tokens in DIRECTORY are reused on restart. The interactive pilot starts
without a signer. End-to-end tests may supply a fresh P-256 public key.
"""

import argparse
import asyncio
import base64
import contextlib
import hashlib
import json
import os
import secrets
import signal
import subprocess
import sys
from pathlib import Path

import uvicorn
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp import Client, FastMCP
from fastmcp.client.transports import StreamableHttpTransport
from fastmcp.server.auth.providers.jwt import StaticTokenVerifier
from starlette.responses import JSONResponse

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hub  # noqa: E402
from apns import PilotPush  # noqa: E402
from approvals import ApprovalQueue  # noqa: E402
from pilot_devices import DeviceRegistry, device_app  # noqa: E402

TOOLS = ["mail_read", "mail_draft", "mail_send", "mail_trash"]
GATED = {"mail_send", "mail_trash"}


def mailbox(port):
    token = os.environ.pop("PILOT_UPSTREAM_TOKEN")
    auth = StaticTokenVerifier(tokens={
        token: {"client_id": "pilot-hub", "scopes": []},
    })
    app = FastMCP("in-memory mailbox", auth=auth)
    snapshot = os.environ.pop("PILOT_MAIL_SNAPSHOT", "")
    folders = (json.loads(Path(snapshot).read_text()) if snapshot else
               {"drafts": [], "sent": [], "trash": []})

    @app.tool
    def read() -> dict:
        """Read the synthetic mailbox."""
        return folders

    @app.tool
    def draft(to: str, subject: str, body: str) -> int:
        """Save a dummy draft and return its index."""
        folders["drafts"].append({"to": to, "subject": subject, "body": body})
        return len(folders["drafts"]) - 1

    @app.tool
    def send(to: str, subject: str, body: str) -> str:
        """Deliver this exact message to the in-memory sent folder."""
        folders["sent"].append({"to": to, "subject": subject, "body": body})
        return "delivered"

    @app.tool
    def trash(draft_index: int) -> str:
        """Trash one immutable, numbered dummy draft."""
        drafts = folders["drafts"]
        if not 0 <= draft_index < len(drafts) or drafts[draft_index] is None:
            raise ValueError("no such draft")
        folders["trash"].append(drafts[draft_index])
        drafts[draft_index] = None
        return "trashed"

    app.run(transport="http", host="127.0.0.1", port=port, show_banner=False)


def client_token(directory, name):
    path = directory / (name + ".token")
    try:
        with path.open("x") as f:
            f.write(secrets.token_hex(32))
    except FileExistsError:
        pass
    return path.read_text().strip()


async def serve_with_devices(app, config, directory, queue, policy, host):
    registry = DeviceRegistry(directory)
    push = PilotPush(directory, registry, policy.audit, queue)
    queue.on_pending = push.notify
    api = device_app(registry, queue, policy)
    device_server = uvicorn.Server(uvicorn.Config(
        api, host=host, port=19899, ssl_certfile=directory / "cert.pem",
        ssl_keyfile=directory / "tls.key", access_log=False,
    ))
    # The loopback MCP server owns signal handling for the process.
    device_server.capture_signals = contextlib.nullcontext
    device_task = asyncio.create_task(device_server.serve())
    try:
        await app.run_http_async(
            host="127.0.0.1", port=config["hub"]["port"],
            show_banner=False, **hub.host_guard(config),
        )
    finally:
        if push.tasks:
            await asyncio.gather(*push.tasks)
        device_server.should_exit = True
        await device_task


def serve(directory, port, mail_port, keyfile, device_host=None):
    os.umask(0o077)
    directory.mkdir(mode=0o700, exist_ok=True)
    if directory.stat().st_mode & 0o077:
        raise ValueError("pilot directory must be private")
    token = secrets.token_hex(32)
    headers = {"Authorization": "Bearer " + token}
    url = f"http://127.0.0.1:{mail_port}/mcp"
    config = {
        "hub": {"state_dir": str(directory), "port": port},
        "upstreams": {"mail": {"url": url, "headers": headers}},
        "groups": {"read": {"access": "read", "allow": ["mail_read"]}},
        "agents": {},
    }
    for name in ("codex", "hermes"):
        credential = client_token(directory, name)
        config["agents"][name] = {
            "allow": TOOLS,
            "token_sha256": hashlib.sha256(credential.encode()).hexdigest(),
        }

    async def dispatch(tool, arguments):
        async with Client(StreamableHttpTransport(url, headers=headers)) as c:
            await c.call_tool(tool.removeprefix("mail_"), arguments)

    public_key = None
    if keyfile:
        public_key = serialization.load_pem_public_key(keyfile.read_bytes())
        if not (isinstance(public_key, ec.EllipticCurvePublicKey)
                and isinstance(public_key.curve, ec.SECP256R1)):
            raise ValueError("expected P-256 public key")
    queue = ApprovalQueue(GATED, public_key, dispatch)
    app = hub.build(config, approvals=queue)
    policy = next(m for m in app.middleware if isinstance(m, hub.Policy))

    @app.custom_route("/approvals/decision", methods=["POST"])
    async def decision(request):
        # The pilot uses a pre-enrolled test public key and no admin endpoint.
        try:
            data = await request.json()
            result = await queue.decide(
                policy.audit, policy.allowed, data["id"], data["digest"],
                data["action"], base64.b64decode(data["signature"],
                                                 validate=True),
            )
        except (ValueError, KeyError, TypeError, InvalidSignature):
            return JSONResponse({"error": "decision rejected"}, 403)
        return JSONResponse({"outcome": result})

    upstream = subprocess.Popen(
        [sys.executable, __file__, "--upstream", str(mail_port)],
        env={**os.environ, "PILOT_UPSTREAM_TOKEN": token},
    )
    pid_fd = None
    try:
        pid_file, pid_fd = hub._claim_pid_file(config)
        if device_host:
            if keyfile:
                raise ValueError("hardware mode requires enrolled device keys")
            asyncio.run(serve_with_devices(app, config, directory, queue,
                                           policy, device_host))
        else:
            app.run(transport="http", host="127.0.0.1", port=port,
                    show_banner=False, **hub.host_guard(config))
    finally:
        if pid_fd is not None:
            pid_file.unlink(missing_ok=True)
            os.close(pid_fd)
        if upstream.poll() is None:
            upstream.send_signal(signal.SIGTERM)
            upstream.wait(timeout=10)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--upstream":
        mailbox(int(sys.argv[2]))
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("directory", type=Path)
        parser.add_argument("port", type=int)
        parser.add_argument("mail_port", type=int)
        parser.add_argument("--public-key", type=Path)
        parser.add_argument("--device-host")
        args = parser.parse_args()
        serve(args.directory.resolve(), args.port, args.mail_port,
              args.public_key, args.device_host)
