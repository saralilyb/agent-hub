"""Deterministic config fragments. No login data or blanket trust settings."""

import hashlib
import json
import os
import shlex
from pathlib import Path

from memory_proxy.guards import require

from . import antigravity
from .protocol import EVENTS, LEGACY, NAME, PREFIX

RUNTIME = (
    "native_memory.py",
    "clients/__init__.py",
    *(
        "clients/native/" + name + ".py"
        for name in (
            "__init__",
            "antigravity",
            "backend",
            "broker",
            "diagnostics",
            "keychain",
            "metrics",
            "peer",
            "protocol",
            "remote",
            "remote_client",
            "service",
            "tracing",
            "transport",
            "workspaces",
        )
    ),
    *(
        "memory_proxy/" + name + ".py"
        for name in (
            "__init__",
            "banks",
            "gateway",
            "guards",
            "ledger",
            "loopback",
            "notes",
            "roots",
            "server",
        )
    ),
)


def artifacts(source):
    files = {name: (source / name).read_bytes() for name in RUNTIME}
    digest = hashlib.sha256()
    for name, data in sorted(files.items()):
        digest.update(name.encode() + b"\0" + hashlib.sha256(data).digest())
    return digest.hexdigest(), files


def stage(source, home):
    """Write a content-addressed, private snapshot. Never modify old ones."""
    require(home.is_absolute() and home.resolve() == home)
    require(
        home.stat().st_uid == os.geteuid() and not home.stat().st_mode & 0o077
    )
    sha, files = artifacts(source)
    base = home / "releases"
    base.mkdir(mode=0o700, exist_ok=True)
    dest = base / sha
    require(
        base.resolve() == base
        and not base.stat().st_mode & 0o077
        and base.stat().st_uid == os.geteuid()
    )
    if not dest.exists():
        dest.mkdir(mode=0o700)
        for name, data in files.items():
            target = dest / name
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with target.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o400)
                stream.write(data)
        for sub in dest.rglob("*"):
            if sub.is_dir():
                sub.chmod(0o500)
        dest.chmod(0o500)
    require(
        dest.resolve() == dest
        and not any(p.is_symlink() for p in dest.rglob("*"))
        and {str(p.relative_to(dest)) for p in dest.rglob("*") if p.is_file()}
        == set(files)
        and artifacts(dest)[0] == sha
    )
    return dest / "native_memory.py"


def command(entry, mode, engine):
    require(Path(entry).is_absolute())
    require(mode in ("hook", "mcp", "notify"))
    require(engine in ("claude", "codex", "antigravity"))
    return ["/usr/bin/python3", "-I", "-B", str(entry), mode, engine]


def registration(entry, engine):
    cmd = shlex.join(command(entry, "hook", engine))
    if engine == "antigravity":
        return antigravity.registration(cmd)

    # These profiles also deploy on hosts without the private runtime.
    # Use exec so the agent stays the direct parent of the interpreter.
    def installed(mode):
        return (
            "p="
            + shlex.quote(str(entry))
            + '; if [ -r "$p" ]; then exec /usr/bin/python3 -I -B "$p" '
            + mode
            + " "
            + engine
            + "; fi"
        )

    cmd = installed("hook")
    matcher = "^" + PREFIX
    output = {}
    for event in EVENTS:
        handler = {
            "type": "command",
            "command": cmd,
            "timeout": 3 if event == "SessionEnd" else 6,
        }
        group = {"hooks": [handler]}
        if event.endswith("ToolUse"):
            group["matcher"] = matcher
        output[event] = [group]
    output["PreToolUse"].append(
        {
            "matcher": LEGACY.pattern,
            "hooks": [{"type": "command", "command": cmd, "timeout": 3}],
        }
    )
    output["PostToolUse"].append(
        {
            "matcher": "^" + PREFIX + "hindsight_recall$",
            "hooks": [
                {
                    "type": "command",
                    "command": installed("notify"),
                    "async": True,
                    "timeout": 55,
                }
            ],
        }
    )
    return {"hooks": output}


def mcp(entry, engine):
    cmd, *args = command(entry, "mcp", engine)
    return {"command": cmd, "args": args}


def append_hooks(current, addition):
    """Preserve other commands, matchers, indexes and unrelated settings."""
    out = json.loads(json.dumps(current))
    for event, new in addition["hooks"].items():
        existing = out.setdefault("hooks", {}).setdefault(event, [])
        if existing[-len(new) :] == new:
            continue
        require("native_memory.py" not in json.dumps(existing))
        existing.extend(new)
    return out


def upgrade_hooks(current, prior, addition):
    """Only replace a reviewed suffix. Refuse edited or reordered hooks."""
    out = json.loads(json.dumps(current))
    require(prior["hooks"].keys() == addition["hooks"].keys() == set(EVENTS))
    for event, old in prior["hooks"].items():
        existing = out["hooks"][event]
        require(old and existing[-len(old) :] == old)
        del existing[-len(old) :]
    return append_hooks(out, addition)


def codex_toml(entry):
    spec = mcp(entry, "codex")
    return (
        "\n[mcp_servers."
        + NAME
        + "]\ncommand = "
        + json.dumps(spec["command"])
        + "\nargs = "
        + json.dumps(spec["args"])
        + "\ntool_timeout_sec = 90\n"
    )
