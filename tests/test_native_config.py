"""Configuration and startup use only private synthetic folders."""

import json
import os
import subprocess
import tomllib
from pathlib import Path

import pytest
from context_stack import BANK
from test_memory_banks import Admin

from clients.native import config, service, transport
from clients.native.protocol import EVENTS, NAME
from clients.native.workspaces import Registry, Workspace
from memory_proxy.guards import Refused

SOURCE = Path(__file__).resolve().parents[1]


def layout(home):
    work = home / "project"
    work.mkdir()
    space = Workspace.identify(work, BANK)
    directory = home / "approved"
    directory.mkdir(mode=0o700)
    service.create(directory / (BANK + ".enroll"), {"create": BANK})
    registry = Registry([space.record()], [BANK])
    return registry, directory, work


def test_staged_runtime_has_no_checkout_or_user_dependencies(tmp_path):
    home = tmp_path.resolve()
    home.chmod(0o700)
    path = config.stage(SOURCE, home)
    assert config.stage(SOURCE, home) == path
    assert not (path.stat().st_mode & 0o222)
    assert not (path.parent / "hub.py").exists()
    path.chmod(0o600)
    path.write_text("corruption")
    with pytest.raises(Refused):
        config.stage(SOURCE, home)
    for directory, _, _ in os.walk(home):
        Path(directory).chmod(0o700)


@pytest.mark.parametrize("engine", ["codex", "claude"])
def test_append_does_not_reorder_or_retrust_existing_hook(engine):
    entry = Path("/absolute path/profile/native_memory.py")
    existing = {"matcher": "guard", "hooks": [{"command": "keep"}]}
    previous = {"other": 7, "hooks": {"PreToolUse": [existing]}}
    fragment = config.registration(entry, engine)
    new = config.append_hooks(previous, fragment)
    assert new["hooks"].keys() == set(EVENTS)
    assert new["other"] == 7 and new["hooks"]["PreToolUse"][0] == existing
    assert len(previous["hooks"]["PreToolUse"]) == 1
    assert config.append_hooks(new, fragment) == new
    updated = config.registration(Path("/new/native_memory.py"), engine)
    assert config.upgrade_hooks(new, fragment, updated) == config.append_hooks(
        previous, updated
    )
    changed = json.loads(json.dumps(new))
    changed["hooks"]["Stop"][-1]["hooks"][0]["timeout"] = 30
    with pytest.raises(Refused):
        config.upgrade_hooks(changed, fragment, updated)
    assert new["hooks"]["PreToolUse"][1]["matcher"] == "^mcp__project_memory__"
    assert new["hooks"]["SessionEnd"][0]["hooks"][0]["timeout"] <= 3
    receipt, notice = new["hooks"]["PostToolUse"]
    assert "async" not in receipt["hooks"][0]
    assert notice["matcher"] == "^mcp__project_memory__hindsight_recall$"
    assert notice["hooks"][0]["async"] is True
    assert " notify " + engine + "; fi" in notice["hooks"][0]["command"]
    raw = config.codex_toml(entry)
    assert "trusted_hash" not in raw and "bypass" not in raw
    parsed = tomllib.loads(raw)["mcp_servers"][NAME]
    assert parsed["args"] == config.command(entry, "mcp", "codex")[1:]


def test_first_run_after_outage_and_ambiguous_upsert(tmp_path):
    home = tmp_path.resolve()
    reg, folder, _ = layout(home)
    upstream = Admin()
    attempt = folder / (BANK + ".attempt")

    def offline(*args):
        raise ConnectionRefusedError

    with pytest.raises(ConnectionRefusedError):
        service.enroll(home, reg, offline)
    assert not attempt.exists()

    def lost(method, path, data=None):
        response = upstream(method, path, data)
        if method == "PUT":
            raise TimeoutError()
        return response

    with pytest.raises(TimeoutError):
        service.enroll(home, reg, lost)
    assert attempt.exists()
    assert not (folder / (BANK + ".json")).exists()
    with pytest.raises(Refused):
        service.enroll(home, reg, upstream)
    assert sum(a == "PUT" for a, _ in upstream.writes) == 1


def test_no_recreation_when_pin_missing_bank_or_reused_name(tmp_path):
    home = tmp_path.resolve()
    reg, folder, _ = layout(home)
    upstream = Admin()
    first = service.enroll(home, reg, upstream)
    assert service.read(folder / (BANK + ".json")) == first
    assert service.enroll(home, reg, upstream) == first
    upstream.banks[BANK] = "2026-12-22T12:10:05.123456Z"
    with pytest.raises(Refused):
        service.enroll(home, reg, upstream)
    del upstream.banks[BANK]
    with pytest.raises(Refused):
        service.enroll(home, reg, upstream)
    assert sum(a == "PUT" for a, _ in upstream.writes) == 1


def test_retry_startup_preserves_stock_listener(monkeypatch):
    attempts = []

    def attach(*args):
        attempts.append(True)
        if len(attempts) < 4:
            raise ConnectionRefusedError

    delays = []
    monkeypatch.setattr(service, "attach", attach)
    monkeypatch.setattr(service.time, "sleep", delays.append)
    service.guarded_attach(None, "http://127.0.0.1:9999", "fixture")
    assert delays == [2, 4, 8] and len(attempts) == 4


def test_roots_and_tool_visibility(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    registry, _, folder = layout(home)
    service.create(home / "roots.json", [str(folder)])
    req = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    monkeypatch.chdir(home)
    assert not transport.dispatch(home, "codex", req)["result"]["tools"]
    monkeypatch.chdir(folder)
    assert registry.lookup(str(folder)).root == folder
    assert len(transport.dispatch(home, "codex", req)["result"]["tools"]) == 4
    read = transport.dispatch(home, "antigravity", req)["result"]
    assert len(read["tools"]) == 3
    assert "hindsight_retain" not in json.dumps(read)
    nested = folder / "nested"
    nested.mkdir()
    (nested / ".git").write_text("gitdir: /invalid")
    with pytest.raises(Refused):
        registry.lookup(str(nested))
    link = folder / "alias"
    link.symlink_to(nested)
    with pytest.raises(Refused):
        registry.lookup(str(link))


def test_distinct_non_git_roots_cannot_share_an_audience(tmp_path):
    root = tmp_path.resolve()
    records = []
    for name in ("A", "B"):
        (root / name).mkdir()
        records.append(Workspace.identify(root / name, BANK).record())
    with pytest.raises(Refused):
        Registry(records, [BANK])


def test_gothub_project_pins_the_flat_ssh_origin(tmp_path):
    folder = tmp_path.resolve()

    def git(*args):
        subprocess.run(
            ["/usr/bin/git", "-C", folder, *args],
            check=True,
            env={
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "PATH": "/usr/bin:/bin",
            },
            capture_output=True,
        )

    git("init", "-q")
    remote = "ssh://gothub/dotfiles.git"
    git("remote", "add", "origin", remote)
    space = Workspace.identify(folder, BANK)
    assert space.origin == remote
    Registry([space.record()], [BANK]).lookup(str(folder)).verify()
    git("config", "remote.origin.url", "ssh://gothub/another.git")
    with pytest.raises(Refused):
        space.verify()
    for other in (
        "ssh://gothub/another.git",
        "ssh://other/dotfiles.git",
        "ssh://gothub/team/dotfiles.git",
        "ssh://gothub/../dotfiles.git",
        "ssh://user@gothub/dotfiles.git",
        "ssh://gothub:2222/dotfiles.git",
        "ssh://gothub/dotfiles.git?extra",
        "ssh://gothub/dotfiles%2fgit.git",
    ):
        git("config", "remote.origin.url", other)
        with pytest.raises(Refused):
            Workspace.identify(folder, BANK)


def test_only_fixed_notice_reaches_next_model_request(monkeypatch, capsys):
    from clients.native.protocol import NOTICE

    attempts = []

    def exchange(home, message, timeout):
        assert message["event"] == "Notice"
        attempts.append(1)
        if len(attempts) == 1:
            return {"waiting": True}
        return {"available": True, "extra": "NEVER INJECT"}

    monkeypatch.setattr(transport, "exchange", exchange)
    monkeypatch.setattr(transport.time, "sleep", lambda n: None)
    transport.notify(None, {"event": "PostToolUse", "tool": "hindsight_recall"})
    assert len(attempts) == 2
    assert json.loads(capsys.readouterr().out) == {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "additionalContext": NOTICE,
        }
    }


@pytest.mark.parametrize("engine", ["codex", "claude", "antigravity"])
def test_legacy_guard_scoped_to_enrollment(tmp_path, engine):
    home = tmp_path.resolve()
    home.chmod(0o700)
    project = home / "own"
    project.mkdir()
    service.create(home / "roots.json", [str(project)])
    path = config.stage(SOURCE, home)
    config_map = config.registration(path, engine)
    if engine == "antigravity":
        guard = config_map[NAME]["PreToolUse"][0]
    else:
        guard = config_map["hooks"]["PreToolUse"][-1]
    command = guard["hooks"][0]["command"]

    def run(cwd, tool, event="PreToolUse"):
        if engine == "antigravity":
            data = dict(
                hookEventName=event,
                toolCall=dict(
                    name="call_mcp_tool",
                    args=dict(ServerName="agent_hub", ToolName=tool),
                ),
            )
        else:
            data = dict(
                hook_event_name=event,
                tool_name="mcp__hub__" + tool,
            )
        result = subprocess.run(
            ["/bin/sh", "-c", command],
            input=json.dumps(dict(data, cwd=str(cwd))),
            capture_output=True,
            text=True,
            check=True,
        )
        assert not result.stderr
        return json.loads(result.stdout) if result.stdout else {}

    try:
        for tool in ("hindsight_retain_dev", "hindsight_recall_shared"):
            assert run(project, tool) == transport.denial(engine)
            assert not run(home, tool)
            assert not run(project, tool, "PostToolUse")
        assert not run(project, "mail_read")
        assert not run(project, "hindsight_status")
        if engine != "antigravity":
            absent = config.registration(home / "not installed", engine)
            command = absent["hooks"]["PreToolUse"][-1]["hooks"][0]["command"]
            # Profiles are shared with hosts lacking this optional package.
            assert not run(project, "hindsight_recall_dev")
    finally:
        for directory, _, _ in os.walk(home):
            Path(directory).chmod(0o700)
