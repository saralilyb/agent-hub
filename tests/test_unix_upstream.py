"""An authenticated local upstream must never reach a TCP listener."""

import asyncio
import os
import secrets
import socket
import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import hub  # noqa: E402


@pytest.fixture
def local():
    # Keep this short enough for sockaddr_un on macOS.
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp).resolve()
        token = root / "token"
        token.write_text(secrets.token_urlsafe(32) + "\n")
        token.chmod(0o600)
        yield {
            "url": "http://127.0.0.1:8765/mcp",
            "socket_uid": os.getuid(),
            "unix_socket": str(root / "server.sock"),
            "bearer_file": str(token),
        }


def test_valid_config_and_redaction(local):
    hub._validate_upstreams({"upstreams": {"local": local}})
    value = hub._private_bearer(local["bearer_file"])
    assert len(value) == 43
    assert hub.REDACTOR.scrub(value) == "<REDACTED>"


@pytest.mark.parametrize("key, value", [
    ("url", "https://example.test/mcp"), ("url", "http://127.0.0.1:0/mcp"),
    ("unix_socket", "relative"), ("unix_socket", "/root/../server.sock"),
    ("unix_socket", ""), ("bearer_file", None), ("bearer_file", "//host/x"),
    ("socket_uid", True), ("socket_uid", -1), ("auth", "oauth"),
    ("headers", {"X-Other": "test"}), ("callback_port", 8888),
])
def test_reject_invalid_combinations(local, key, value):
    local[key] = value
    with pytest.raises(ValueError):
        hub._validate_upstreams({"upstreams": {"local": local}})


def test_reject_incomplete_config(local):
    for missing in local:
        spec = {k: v for k, v in local.items() if k != missing}
        with pytest.raises(ValueError):
            hub._validate_upstreams({"upstreams": {"local": spec}})


def test_reject_unsafe_credentials(local):
    token = Path(local["bearer_file"])
    link = token.with_name("link")
    link.symlink_to(token)
    with pytest.raises(OSError):
        hub._private_bearer(link)
    token.chmod(0o644)
    with pytest.raises(ValueError):
        hub._private_bearer(token)
    token.chmod(0o600)
    token.write_text(secrets.token_urlsafe(32) + "\nextra")
    with pytest.raises(ValueError):
        hub._private_bearer(token)
    with pytest.raises(ValueError):
        hub._private_bearer(token.parent)


def test_reject_unsafe_sockets(local):
    path = Path(local["unix_socket"])
    uid = os.getuid()
    with socket.socket(socket.AF_UNIX) as sock:
        sock.bind(str(path))
        hub._check_socket(path, uid)
        with pytest.raises(ValueError):
            hub._check_socket(path, uid + 1)
        with pytest.raises(ValueError):
            hub._check_socket(Path(local["bearer_file"]), uid)
        link = path.with_name("link")
        link.symlink_to(path)
        with pytest.raises(ValueError):
            hub._check_socket(link, uid)
        path.parent.chmod(0o777)
        with pytest.raises(ValueError):
            hub._check_socket(path, uid)


def test_uds_only_even_on_redirect_and_when_missing(local, monkeypatch):
    async def run():
        seen = []
        token = Path(local["bearer_file"]).read_text().strip()

        async def handler(reader, writer):
            request = await reader.readuntil(b"\r\n\r\n")
            expected = f"Authorization: Bearer {token}\r\n".encode()
            seen.append(expected in request)
            writer.write(b"HTTP/1.1 302 Found\r\nLocation: /other\r\n"
                         b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            await writer.wait_closed()

        with socket.socket() as tcp:
            tcp.bind(("127.0.0.1", 0))
            tcp.listen()
            tcp.setblocking(False)
            local["url"] = f"http://127.0.0.1:{tcp.getsockname()[1]}/mcp"
            monkeypatch.setenv("HTTP_PROXY", local["url"])
            factory = hub._unix_transport(local).httpx_client_factory
            with pytest.raises(FileNotFoundError):
                factory()
            server = await asyncio.start_unix_server(
                handler, path=local["unix_socket"]
            )
            async with server, factory(follow_redirects=True) as client:
                r = await client.get(local["url"])
                assert r.status_code == 302 and seen == [True]
            with pytest.raises(BlockingIOError):
                tcp.accept()

    asyncio.run(run())


def test_hub_recovers_when_login_service_starts(local):
    import uvicorn
    from fastmcp import Client, FastMCP

    async def run():
        backend = FastMCP("fixture")

        @backend.tool
        def ping() -> str:
            return "ok"

        parent = FastMCP("hub")

        @parent.tool
        def other() -> str:
            return "available"

        proxy, shared = hub.upstream_proxy("local", local, store=None)
        assert shared is None
        options = proxy.client_factory()._transport_options
        assert not options.forward_incoming_headers
        parent.mount(proxy, namespace="local")
        path = Path(local["unix_socket"])

        async def names():
            async with Client(parent) as client:
                return {t.name for t in await client.list_tools()}

        assert await names() == {"other"}
        with socket.socket(socket.AF_UNIX) as stale:
            stale.bind(str(path))
        assert await names() == {"other"}
        path.unlink()
        secret = Path(local["bearer_file"]).read_text().strip()
        app = backend.http_app(path="/mcp")
        seen = []

        async def check(scope, receive, send):
            if scope["type"] == "http":
                header = dict(scope["headers"]).get(b"authorization")
                seen.append(header == ("Bearer " + secret).encode())
            await app(scope, receive, send)

        server = uvicorn.Server(uvicorn.Config(
            check, uds=str(path), log_level="error", access_log=False
        ))
        task = asyncio.create_task(server.serve())
        try:
            async with asyncio.timeout(10):
                while not server.started:
                    if task.done():
                        await task
                        pytest.fail("test server stopped early")
                    await asyncio.sleep(0.01)
            assert await names() == {"other", "local_ping"}
            assert seen and all(seen)
            path.parent.chmod(0o777)
            assert await names() == {"other"}
            path.parent.chmod(0o700)
            assert await names() == {"other", "local_ping"}
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, 5)

    asyncio.run(run())
