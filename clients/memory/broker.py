"""Only the parent owns bearer tokens. Give the CLI one private MCP pipe."""

import asyncio
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

import httpx2
from fastmcp import Client
from fastmcp.client.transports import StreamableHttpTransport

from memory_proxy.guards import Refused, require
from memory_proxy.server import unique

from .engines import TOOLS


def _factory(**kwargs):
    kwargs.update(trust_env=False, follow_redirects=False)
    kwargs.setdefault("timeout", 70)
    return httpx2.AsyncClient(**kwargs)


async def _request(url, bearer, grant, call):
    headers = {"Authorization": "Bearer " + bearer}
    if grant:
        headers["X-Memory-Grant"] = grant
    transport = StreamableHttpTransport(
        url,
        headers=headers,
        httpx_client_factory=_factory,
    )
    async with Client(transport, timeout=75) as client:
        if call is None:
            return {
                tool.name: {
                    "name": tool.name,
                    "description": tool.description,
                    "inputSchema": dict(
                        tool.input_schema, additionalProperties=False
                    ),
                    "annotations": {"readOnlyHint": tool.name != TOOLS[-1]},
                }
                for tool in await client.list_tools()
                if tool.name in TOOLS
            }
        result = await client.call_tool(*call)
        require(
            not result.is_error and isinstance(result.structured_content, dict)
        )
        return result.structured_content


def hub(url, bearer, grant=None, call=None):
    return asyncio.run(_request(url, bearer, grant, call))


def _verify_peer(stream, pid):
    if sys.platform == "darwin":
        # SOL_LOCAL, LOCAL_PEERPID (sys/un.h). The directory is 0700.
        child = stream.getsockopt(0, 2)
    elif sys.platform.startswith("linux"):
        child, uid, _ = struct.unpack(
            "iII",
            stream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
        )
        require(uid == os.geteuid())
    else:
        raise Refused()
    result = subprocess.run(
        ["/bin/ps", "-o", "ppid=", "-p", str(child)],
        env={"PATH": "/bin"},
        capture_output=True,
        check=True,
        timeout=3,
    )
    require(pid > 1 and int(result.stdout.strip()) == pid)


def _dispatch(task, req):
    require(isinstance(req, dict) and req.get("jsonrpc") == "2.0")
    method = req["method"]
    if "id" not in req:
        require(method.startswith("notifications/"))
        return None
    request_id = req["id"]
    require(type(request_id) in (str, int))
    base = {"id": request_id, "jsonrpc": "2.0"}
    if method == "initialize":
        result = {
            "protocolVersion": req["params"]["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "agent_hub", "version": "1"},
        }
    elif method == "tools/list":
        result = {"tools": list(task.tools.values())}
    elif method == "ping":
        result = {}
    elif method == "tools/call":
        params = req["params"]
        name = params["name"]
        args = params.get("arguments", {})
        try:
            require(name in task.tools and isinstance(args, dict))
            allowed = task.tools[name]["inputSchema"]["properties"]
            require(args.keys() <= allowed.keys())
            data = task.dispatch(name, args)
            result = {
                "structuredContent": data,
                "isError": False,
                "content": [{"type": "text", "text": json.dumps(data)}],
            }
        except Exception:
            result = {
                "isError": True,
                "content": [
                    {
                        "type": "text",
                        "text": "Memory unavailable. Do not assume success "
                        "or retry a write under another ID.",
                    }
                ],
            }
    else:
        return dict(base, error={"code": -32601, "message": "Unavailable"})
    return dict(base, result=result)


@contextmanager
def pipe(task):
    with (
        tempfile.TemporaryDirectory(prefix="mem-", dir="/tmp") as directory,
        socket.socket(socket.AF_UNIX) as server,
    ):
        path = str(Path(directory) / "mcp")
        server.bind(path)
        server.listen(1)
        server.settimeout(0.25)
        stop = threading.Event()
        spawned = threading.Event()
        pid = 0

        def record(child_pid):
            nonlocal pid
            pid = child_pid
            spawned.set()

        def serve():
            try:
                while not stop.is_set():
                    try:
                        stream, _ = server.accept()
                    except TimeoutError:
                        continue
                    with stream, stream.makefile("rb") as reader:
                        require(spawned.wait(5))
                        _verify_peer(stream, pid)
                        while line := reader.readline(65537):
                            require(len(line) <= 65536 and line.endswith(b"\n"))
                            req = json.loads(line, object_pairs_hook=unique)
                            result = _dispatch(task, req)
                            if stop.is_set():
                                return
                            packet = (
                                json.dumps(result).encode() if result else b""
                            )
                            stream.sendall(packet + b"\n")
                    return
            except Exception:
                stop.set()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            yield (
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(Path(__file__).with_name("stdio.py")),
                    path,
                ],
                record,
            )
        finally:
            task.active.clear()
            stop.set()
            thread.join(timeout=1)
