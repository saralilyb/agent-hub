"""Native foreground adapters. Protocol fixtures contain no live material."""

import io
import json
import os
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

from clients.memory import engines as e

TASK = "Check a fictional receipt rule"
RECEIPT = {"context": "project-test", "receipt": "mock-evidence"}
TOOL = "hub_whoami"
NATIVE = "mcp__agent_hub__hub_whoami"


@pytest.fixture
def task(tmp_path, monkeypatch):
    root, home, config = (tmp_path / p for p in ("project", "home", "profile"))
    for path in (root, home, config):
        path.mkdir(mode=0o700)
    env = {
        "HOME": str(home), "PATH": "/usr/bin:/bin",
        "CLAUDE_CONFIG_DIR": str(config), "CODEX_HOME": str(config),
        "OPENAI_API_KEY": "never-forward", "ANTHROPIC_BASE_URL": "unapproved",
    }
    monkeypatch.setenv("TOKEN_FROM_PARENT", "private")
    callbacks = []
    return SimpleNamespace(
        root=root, profile=config, env=env, seen=callbacks,
        kwargs=dict(
            executable=Path(sys.executable), root=root, prompt=TASK,
            bridge=[sys.executable, "-I", "bridge.py"], env=env,
            spawned=lambda pid: callbacks.append(("pid", pid)),
            started=lambda thread: callbacks.append(("bound", thread)),
            completed=lambda name, data: callbacks.append((name, data)),
        ),
    )


def codex_events():
    call = {"type": "mcp_tool_call", "id": "a", "tool": TOOL,
            "server": "agent_hub", "arguments": {}}
    return [
        {"type": "thread.started", "thread_id": str(uuid.uuid4())},
        {"type": "item.completed", "item": {
            "type": "error", "severity": "warning",
        }},
        {"type": "turn.started"},
        {"type": "item.started", "item": dict(call, status="in_progress")},
        {"type": "item.completed", "item": dict(
            call, status="completed", result={"structured_content": RECEIPT},
        )},
        {"type": "item.completed", "item": {
            "type": "agent_message", "text": "Done",
        }},
        {"type": "turn.completed"},
    ]


def claude_events(root, request):
    return [
        {"type": "command_lifecycle", "command_uuid": request["uuid"]},
        {"type": "system", "subtype": "init", "cwd": str(root),
         "permissionMode": "dontAsk", "tools": [NATIVE, "Read"],
         "mcp_servers": [{"name": "agent_hub", "source": "dynamic",
                          "status": "connected"}]},
        dict(request, isReplay=True),
        {"type": "assistant", "message": {
            "role": "assistant", "content": [
                {"type": "tool_use", "name": NATIVE, "id": "abc"},
            ],
        }},
        {"type": "user", "uuid": str(uuid.uuid4()), "parent_tool_use_id": None,
         "message": {"role": "user", "content": [
             {"type": "tool_result", "tool_use_id": "abc"},
         ]}, "tool_use_result": {"structuredContent": RECEIPT}},
        {"type": "result", "subtype": "success", "is_error": False,
         "result": "Done"},
        {"type": "command_lifecycle", "command_uuid": request["uuid"]},
    ]


def fake_process(task, monkeypatch, engine):
    def child(args, **kw):
        assert TASK not in str(args)
        assert kw["start_new_session"] and kw["cwd"] == task.root
        assert kw["stderr"] == subprocess.DEVNULL
        assert not {"TOKEN_FROM_PARENT", "OPENAI_API_KEY", "ANTHROPIC_BASE_URL",
                    "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"} & kw["env"].keys()
        assert e.GUIDANCE in str(args)
        assert not {"--resume", "--continue", "--trust", "fork"} & set(args)
        if engine == "codex":
            assert args[1] == "exec" and args[-1] == "-"
            assert {"--ephemeral", "--no-subagents", "--strict-config"} <= set(
                args
            )
            assert 'default_permissions="project-read"' in args
            events = codex_events()
            task.expected = events[0]["thread_id"]
        else:
            assert {"--restricted", "--strict-mcp-config",
                    "--no-session-persistence"} <= set(args)
            task.expected = args[args.index("--session-id") + 1]

        class Child:
            stdin = io.BytesIO()
            pid = 123
            stdout = io.BytesIO()
            wait = poll = staticmethod(lambda: 0)

            def __enter__(self):
                def submit(data):
                    assert task.seen == [("pid", self.pid)]
                    if engine == "claude":
                        request = json.loads(data)
                        assert request["message"]["content"] == TASK
                        assert request["session_id"] == task.expected
                        stream = [dict(item, session_id=task.expected)
                                  for item in claude_events(task.root, request)]
                    else:
                        assert data.decode() == TASK
                        stream = events
                    self.stdout = io.BytesIO(
                        b"".join(json.dumps(item).encode() + b"\n"
                                 for item in stream)
                    )
                self.stdin.write = submit
                return self

            def __exit__(self, *args):
                self.stdout.close()

        return Child()

    monkeypatch.setattr(e.subprocess, "Popen", child)


@pytest.mark.parametrize("engine", ["codex", "claude"])
def test_fresh_launch_and_receipt(task, monkeypatch, engine):
    fake_process(task, monkeypatch, engine)
    assert e.run(engine, **task.kwargs) == "Done"
    assert task.seen == [
        ("pid", 123), ("bound", task.expected), (TOOL, RECEIPT),
    ]


@pytest.mark.parametrize("problem", ["parent", "order", "id", "service",
                                    "error", "repeat", "arguments", "resume"])
def test_no_codex_receipt_for_other_sources(task, problem):
    events = codex_events()
    if problem == "parent":
        events[0]["forked_from_id"] = "old"
    elif problem == "order":
        del events[2]
    elif problem == "id":
        events[4]["item"]["id"] = "other"
    elif problem == "service":
        events[4]["item"]["server"] = "other"
    elif problem == "error":
        events[4]["item"]["error"] = "untrusted"
    elif problem == "repeat":
        events.insert(3, events[2])
    elif problem == "arguments":
        events[4]["item"]["tool"] = "hindsight_retain"
    elif problem == "resume":
        events.insert(2, events[0])
    try:
        result = e._codex_answer(events, task.kwargs["started"],
                                 task.kwargs["completed"])
    except e.EngineError:
        assert problem != "error"
    else:
        assert problem == "error" and result == "Done"
    assert (TOOL, RECEIPT) not in task.seen


@pytest.mark.parametrize("problem", ["parent", "extra", "id", "session",
                                    "cwd", "replay", "message", "generated"])
def test_claude_only_binds_the_submitted_human_action(task, problem):
    request = {"type": "user", "session_id": "fresh", "uuid": "action",
               "message": {"role": "user", "content": TASK}}
    events = [dict(item, session_id="fresh")
              for item in claude_events(task.root, request)]
    if problem == "parent":
        events[2]["parent_tool_use_id"] = "subagent"
    elif problem == "extra":
        events[1]["tools"].append("mcp__second_hub__hub_whoami")
    elif problem == "id":
        events[2]["uuid"] = "other-action"
    elif problem == "session":
        events[2]["session_id"] = "old"
    elif problem == "cwd":
        events[1]["cwd"] = str(task.profile)
    elif problem == "replay":
        del events[2]["isReplay"]
    elif problem == "message":
        events[2]["message"] = {"role": "user", "content": "different"}
    else:
        events[2] = events[4]  # A tool result also has the user role.
    with pytest.raises(e.EngineError):
        e._claude_answer(events, task.root, request, task.kwargs["started"],
                         task.kwargs["completed"])
    assert task.seen == []


@pytest.mark.parametrize("problem", ["profile", "project", "hook",
                                    "relative", "shared"])
def test_unsafe_profile_fails_before_launch(task, problem):
    if problem == "profile":
        (task.profile / "config.toml").write_text('[mcp_servers.legacy]\n')
    if problem == "project":
        (task.root / ".codex").mkdir()
    if problem == "hook":
        (task.profile / "hooks.json").write_text("{}")
    if problem == "relative":
        task.env["PATH"] += os.pathsep + "."
    if problem == "shared":
        task.profile.chmod(0o755)
    with pytest.raises(e.EngineError):
        e.run("codex", **task.kwargs)
    assert task.seen == []


@pytest.mark.parametrize("raw", [b"private\n", b'{"type":"end"}', b"[]\n"])
def test_unparseable_input_does_not_leak(raw):
    with pytest.raises(e.EngineError) as info:
        list(e._events(io.BytesIO(raw)))
    assert "private" not in str(info.value)


@pytest.mark.parametrize("read_only", [True, False])
def test_only_explicit_note_mode_allows_a_scoped_write(task, read_only):
    exe = task.kwargs["executable"]
    bridge = task.kwargs["bridge"]
    args = e._codex(exe, task.root, bridge, read_only)
    settings = tomllib.loads("\n".join(
        args[i + 1] for i, value in enumerate(args) if value == "-c"
    ))
    assert settings["default_permissions"] == "project-read"
    assert not settings["permissions"]["project-read"]["network"]["enabled"]
    assert "approval_policy" not in settings
    assert set(settings["mcp_servers"]) == {"agent_hub"}
    server = settings["mcp_servers"]["agent_hub"]
    assert server["required"]
    allowed = ("hub_whoami", "hindsight_recall", "hindsight_reflect")
    if read_only:
        assert "tools" not in server
    else:
        allowed += ("hindsight_retain",)
        assert server["tools"] == {
            "hindsight_retain": {"approval_mode": "approve"},
        }
    assert tuple(server["enabled_tools"]) == allowed
    args = e._claude(bridge, "fresh", read_only)
    assert args[args.index("--permission-mode") + 1] == "dontAsk"
    assert args[args.index("--tools") + 1] == "Glob,Grep,Read"
    tail = args[args.index("--allowedTools") + 1:]
    if read_only:
        assert tail[-2:] == [
            "--disallowedTools", "mcp__agent_hub__hindsight_retain",
        ]
        tail = tail[:-2]
    assert tail == [f"mcp__agent_hub__{name}" for name in allowed]


def test_replayed_call_does_not_issue_a_second_receipt(task):
    events = codex_events()
    events[5:5] = events[3:5]
    with pytest.raises(e.EngineError):
        e._codex_answer(events, task.kwargs["started"],
                        task.kwargs["completed"])
    assert task.seen.count((TOOL, RECEIPT)) == 1


def test_hidden_write_never_acknowledged(task):
    events = codex_events()
    for event in events[3:5]:
        event["item"]["tool"] = "hindsight_retain"
    with pytest.raises(e.EngineError):
        e._codex_answer(events, task.kwargs["started"],
                        task.kwargs["completed"])
    assert [name for name, _ in task.seen] == ["bound"]
