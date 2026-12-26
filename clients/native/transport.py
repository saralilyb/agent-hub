"""Stdio and hooks live in short-lived processes outside project imports."""

import json
import os
import socket
import sys
import time
from pathlib import Path

from memory_proxy.guards import Refused, require
from memory_proxy.server import unique

from . import antigravity, diagnostics
from .protocol import (
    BUFFER,
    CLAUDE_GUIDANCE,
    GUIDANCE,
    NAME,
    NOTICE,
    OPENING,
    TriggerDenied,
    encode,
    event,
    invocation,
    legacy,
    schemas,
)

UNAVAILABLE = (
    "Project memory unavailable for this call. Check the enrolled workspace "
    "and hook status. After an update, start a fresh conversation. "
    "Verify locally. Do not switch banks or retry a write "
    "with a new ID."
)
DENIAL = (
    "Legacy memory is disabled in this project. Use project_memory only "
    "when authorized for this turn. If unavailable, verify locally."
)


def denial(engine):
    if engine == "antigravity":
        return {"decision": "deny", "reason": DENIAL}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": DENIAL,
        }
    }


class NegativeReply(Refused):
    """The local broker sent a negative envelope, with no reason disclosed."""


def exchange(home, request, timeout):
    raw = encode(request).encode()
    require(len(raw) < 16000)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect(str(home / "project.sock"))
        sock.sendall(raw + b"\n")
        line = sock.makefile("rb").readline(BUFFER)
    require(line.endswith(b"\n"))
    response = json.loads(line, object_pairs_hook=unique)
    if response.get("ok") is False:
        raise NegativeReply()
    require(response.get("ok") is True)
    return response["value"]


def location(home, cwd):
    # Unregistered paths never go to the proxy, even on this device.
    roots = json.loads((home / "roots.json").read_text())
    path = Path(cwd)
    if path.is_absolute() and ".." not in path.parts:
        if any(path.is_relative_to(root) for root in roots):
            return str(path)
    return ""


def working_directory(home, engine):
    """macOS can withhold a name while exposing the directory's identity."""
    try:
        cwd = os.getcwd()
    except PermissionError:
        if engine != "codex":
            return ""
        from .service import registry_for

        # Discovery can precede SessionStart. It cannot grant a call.
        host = os.uname().nodename.split(".")[0].lower()
        _, registry = registry_for(home, host)
        return registry.unfiled_identity()
    return location(home, cwd)


def notify(home, message):
    """The two PostToolUse handlers can start in either order."""
    require(message["event"] == "PostToolUse")
    require(message["tool"] == "hindsight_recall")
    request = dict(message, event="Notice")
    end = time.monotonic() + 45
    while time.monotonic() < end:
        result = exchange(home, request, 4)
        if result.get("available") is True:
            print(
                encode(
                    {
                        "hookSpecificOutput": {
                            "hookEventName": "PostToolUse",
                            "additionalContext": NOTICE,
                        }
                    }
                )
            )
            return
        if result.get("waiting") is not True:
            return
        time.sleep(3)


def hook(home, engine, background=False):
    line = sys.stdin.buffer.read(4_194_305)
    require(len(line) <= 4_194_304)
    data = json.loads(line, object_pairs_hook=unique)
    if legacy(engine, data):
        if location(home, data["cwd"]):
            print(encode(denial(engine)))
        return
    if engine == "antigravity":
        message = antigravity.event(data, os.environ)
        if message is None:
            return
    else:
        message = event(engine, data, os.environ)
    message["cwd"] = location(home, data["cwd"])
    del line, data
    if background:
        require(engine in ("codex", "claude"))
        return notify(home, message)
    if engine == "antigravity" and message["event"] == "Pulse":
        # This hook is on the model's critical path. Skip on slow lookups.
        if exchange(home, message, 0.35).get("available") is True:
            print(encode(antigravity.guidance(notice=True)))
        return
    result = exchange(home, message, 4)
    if message["event"] == "UserPromptSubmit" and result.get("active"):
        if engine == "antigravity":
            print(encode(antigravity.guidance()))
            return
        # Never put retrieved material in a system or developer message.
        guidance = CLAUDE_GUIDANCE if engine == "claude" else GUIDANCE
        print(
            encode(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "UserPromptSubmit",
                        "additionalContext": guidance,
                    }
                }
            )
        )


def _visible(home, engine):
    try:
        return bool(working_directory(home, engine))
    except Exception:
        # Discovery can precede registration. Never grant a call here.
        return False


def dispatch(home, engine, req):
    require(req.get("jsonrpc") == "2.0")
    if "id" not in req:
        return None
    result = {"jsonrpc": "2.0", "id": req["id"]}
    method = req["method"]
    params = req.get("params", {})
    if method == "initialize":
        output = {
            "protocolVersion": params["protocolVersion"],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": NAME, "version": "1.0.0"},
        }
        if engine in ("codex", "claude") and _visible(home, engine):
            output["instructions"] = OPENING
    elif method == "tools/list":
        available = []
        if _visible(home, engine):
            for tool in schemas():
                name = tool["name"]
                if engine == "antigravity" and name == "hindsight_retain":
                    continue
                # Show only the read tool up front in Claude's tool search.
                # No change to permissions or the required one-use ticket.
                if engine == "claude" and name == "hindsight_recall":
                    tool["_meta"] = {"anthropic/alwaysLoad": True}
                available.append(tool)
        output = {"tools": available}
    elif method == "ping":
        output = {}
    elif method == "tools/call":
        failure = "metadata_denied"
        try:
            if engine == "antigravity":
                message = antigravity.invocation(params, os.environ)
            else:
                message = invocation(engine, params, os.environ)
            failure = "workspace_unavailable"
            message["cwd"] = working_directory(home, engine)
            require(message["cwd"])
            failure = "transport_error"
            response = exchange(home, message, 75)
            output = {
                "content": [{"type": "text", "text": encode(response)}],
                "isError": False,
            }
        except Exception as exc:
            if isinstance(exc, TriggerDenied):
                failure = "trigger_denied"
            elif isinstance(exc, NegativeReply):
                failure = "broker_negative"
            output = {
                "isError": True,
                "content": [{"type": "text", "text": UNAVAILABLE}],
            }
        if isinstance(params, dict) and params.get("name") is not None:
            events = ("attempt", failure) if output["isError"] else ("attempt",)
            diagnostics.count(home, engine, params.get("name"), *events)
    else:
        return dict(result, error={"code": -32601, "message": "Unknown method"})
    return dict(result, result=output)


def serve(home, engine):
    require(engine in ("codex", "claude", "antigravity"))
    while True:
        line = sys.stdin.buffer.readline(BUFFER)
        if not line or not line.endswith(b"\n"):
            return
        req = json.loads(line, object_pairs_hook=unique)
        response = dispatch(home, engine, req)
        if response is not None:
            print(encode(response), flush=True)
