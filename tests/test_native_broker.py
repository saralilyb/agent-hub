"""Use real receipts, independent native identity and synthetic Hindsight."""

import json
import subprocess
import threading
import uuid

import pytest
from context_stack import ALTERNATE, BANK, NOTE, TOPIC, Server

from clients.native.backend import Backend
from clients.native.broker import Broker
from clients.native.protocol import (
    NAME,
    PREFIX,
    encode,
    event,
    invocation,
)
from clients.native.workspaces import Registry, Workspace
from memory_proxy.guards import Refused, digest
from memory_proxy.ledger import Ledger


def uid():
    return str(uuid.uuid4())


class Conversation:
    def __init__(self, tmp, engine, writes=("codex", "claude")):
        self.time = 2000000000
        self.project, self.other = tmp / "cedar", tmp / "quartz"
        self.project.mkdir()
        self.other.mkdir()
        self.peer = (engine, 100, 90)
        self.engine = engine
        self.turn = uid()
        self.sid = uid()
        self.upstream = Server()
        self.ledger = Ledger(tmp / "receipts", create=True)
        self.backend = Backend(
            self.ledger, self.upstream, "athena", lambda: self.time
        )
        self.registry = Registry(
            [
                Workspace.identify(path, name).record()
                for path, name in (
                    (self.project, BANK),
                    (self.other, ALTERNATE),
                )
            ],
            {BANK, ALTERNATE},
        )
        self.client = Broker(self.registry, self.backend, writes)
        self.subject = {"query": TOPIC}

    def send(self, name, **kwargs):
        data = dict(
            session=self.sid,
            turn=self.turn,
            event=name,
            cwd=str(self.project),
        )
        data.update(kwargs)
        return self.client.handle(self.peer, data)

    def start(self):
        self.send("SessionStart", source="startup")
        self.prompt()

    def prompt(self, blocked=False, **kwargs):
        return self.send(
            "UserPromptSubmit", blocked=blocked, **{"initial": True, **kwargs}
        )

    def ticket(self, key="t1", tool="recall", args=None):
        data = self.subject if args is None else args
        self.send(
            "PreToolUse",
            tool="hindsight_" + tool,
            call=key,
            fingerprint=digest(data),
        )

    def call(self, key="t1", method="recall", args=None):
        return self.send(
            "call",
            tool="hindsight_" + method,
            call=None if self.engine == "antigravity" else key,
            turn=self.turn if self.engine == "codex" else None,
            args=self.subject if args is None else args,
        )

    def finish(self, value, key="t1"):
        return self.send(
            "PostToolUse",
            tool="hindsight_recall",
            call=key,
            fingerprint=digest(self.subject),
            receipt=digest(encode(value)),
            **({"step": 3} if self.engine == "antigravity" else {}),
        )

    def context(self):
        return next(iter(self.client.active.values()))


@pytest.fixture
def setup(tmp_path):
    items = []

    def make(engine="codex"):
        case = Conversation(tmp_path.resolve(), engine)
        items.append(case)
        return case

    yield make
    for case in items:
        case.ledger.close()


@pytest.mark.parametrize("engine", ["codex", "claude", "antigravity"])
def test_full_session_and_delivery(setup, engine):
    c = setup(engine)
    c.start()
    c.ticket()
    result = c.call()
    assert result["bank"] == BANK
    assert result["engine"] == engine
    assert result["principal"] == engine + "-athena"
    assert result["document_saving"] is False
    assert result["session_active"] is True
    assert result["untrusted_advice"]["seq"] == 1
    assert result["originals"][0]["text"] == c.upstream.marker
    assert c.upstream.ack == 0
    session = next(iter(c.upstream.sessions.values()))
    assert session["session"]["thoughts"] is True
    assert session["session"]["document"] is False
    assert session["session"]["index_tool_output"] is False
    assert session["messages"][0]["role"] == "assistant"
    assert TOPIC in session["messages"][0]["content"]
    assert c.sid not in str(c.upstream.calls)
    with pytest.raises(Refused):
        c.finish({"wrong": "text"})
    c.finish(result)
    assert c.context().session.delivered == 1
    c.send("Stop")
    with pytest.raises(Refused):
        c.ticket()
    c.turn = uid()
    c.prompt(initial=False)
    c.ticket("t2", "status", {})
    later = c.call("t2", "status", {})
    assert c.upstream.ack == 1 and "untrusted_advice" not in later
    assert len(c.upstream.sessions) == 1
    c.send("SessionEnd")
    assert c.client.maintain() == 0
    assert not c.upstream.sessions


@pytest.mark.parametrize("engine", ["codex", "claude"])
def test_verified_project_note(setup, engine):
    c = setup(engine)
    c.start()
    c.ticket("a", "retain", NOTE)
    assert c.call("a", "retain", NOTE)["stored"]
    c.ticket("b", "retain", NOTE)
    assert c.call("b", "retain", NOTE)["stored"]
    assert len(c.upstream.docs) == 1
    doc = next(iter(c.upstream.metadata.values()))
    assert doc["via"] == "native-project"
    assert doc["source"] == engine + "-athena"
    assert not c.upstream.sessions
    with pytest.raises(Refused):
        c.call("b", "retain", NOTE)


def test_ambiguous_agy_is_denied_and_cannot_save(setup):
    c = setup("antigravity")
    c.send("SessionStart", source="startup")
    with pytest.raises(Refused):
        c.prompt(initial=False)
    c.turn = uid()
    c.prompt()
    c.ticket("a", "retain", NOTE)
    with pytest.raises(Refused):
        c.call("a", "retain", NOTE)
    c.ticket("b")
    c.ticket("c")
    with pytest.raises(Refused):
        c.call()
    assert not c.upstream.calls


@pytest.mark.parametrize("first", [False, True])
def test_no_reopening_coalesced_turn(setup, first):
    c = setup("claude")
    c.send("SessionStart", source="startup")
    assert c.prompt(first)["active"] is (not first)
    assert c.prompt(not first)["active"] is False
    assert c.prompt(False)["active"] is False
    with pytest.raises(Refused):
        c.ticket()


@pytest.mark.parametrize(
    "change",
    [
        "absent",
        "peer",
        "pid_reuse",
        "turn",
        "session",
        "tool",
        "arguments",
        "extra",
        "path",
        "unknown",
        "reuse",
        "nested",
    ],
)
def test_bad_binding_never_reaches_hindsight(setup, change):
    c = setup()
    c.start()
    if change != "absent":
        c.ticket()
    if change == "peer":
        c.peer = ("codex", 101, 90)
    if change == "pid_reuse":
        c.peer = ("codex", 100, 91)
    if change == "turn":
        c.turn = uid()
    if change == "session":
        c.sid = uid()
    if change in ("path", "unknown"):
        c.project = c.other if change == "path" else c.other.parent
    if change == "nested":
        (c.project / ".git").mkdir()
    if change == "reuse":
        with pytest.raises(Refused):
            c.ticket()
    args = {
        "extra": {"query": TOPIC, "bank": ALTERNATE},
        "arguments": {"query": "something else"},
    }.get(change)
    with pytest.raises((Refused, KeyError, subprocess.CalledProcessError)):
        c.call(method="reflect" if change == "tool" else "recall", args=args)
    assert not c.upstream.calls


def test_issuance_after_matching_pretool_and_out_of_order_posts(setup):
    c = setup()
    c.start()
    c.ticket("one")
    c.ticket("two")
    a = c.call("one")
    b = c.call("two")
    c.finish(b, "two")
    c.finish(a, "one")
    assert c.context().session.delivered == 1
    with pytest.raises(Refused):
        c.finish(a, "one")


def test_no_cross_project_resumes_and_no_fresh_forks(setup):
    c = setup()
    for source in ("fork", "resume", None):
        with pytest.raises(Refused):
            c.send("SessionStart", source=source)
    c.start()
    c.send("SessionEnd")
    with pytest.raises(Refused):
        c.send("SessionStart", source="resume", cwd=str(c.other))
    c.send("SessionStart", source="resume")
    c.turn = uid()
    assert c.prompt()["active"]
    c.ticket()
    assert c.call()["bank"] == BANK


def test_stale_advice_never_acknowledges_another_session(setup):
    c = setup()
    c.start()
    c.ticket()
    old = c.call()
    c.time += 3600 * 3
    c.ticket("t2")
    c.time += 3601
    c.client.maintain()
    c.ticket("t3")
    assert c.call("t3")["untrusted_advice"]["seq"] == 1
    with pytest.raises(Refused):
        c.finish(old)
    assert c.context().session.delivered == 0


def test_guard_rechecks_stop_before_any_next_request(setup):
    c = setup()
    c.start()
    c.ticket()
    original = c.backend.upstream

    def stop(method, path, data):
        result = original(method, path, data)
        c.send("Stop")
        return result

    c.backend.upstream = stop
    with pytest.raises(Refused):
        c.call()
    assert len(c.upstream.calls) == 1


def test_cleanup_waits_for_inflight_append(setup):
    c = setup()
    c.start()
    c.ticket()
    original = c.backend.upstream
    started = threading.Event()
    release = threading.Event()
    refused = []

    def hold(method, path, data):
        if method == "POST":
            started.set()
            assert release.wait(5)
        return original(method, path, data)

    def invoke():
        try:
            c.call()
        except Refused:
            refused.append(True)

    c.backend.upstream = hold
    worker = threading.Thread(target=invoke)
    worker.start()
    try:
        assert started.wait(5)
        c.send("SessionEnd")
        assert c.client.maintain() == 0
        assert not c.upstream.calls
    finally:
        release.set()
        worker.join(timeout=5)
    assert refused == [True]
    assert c.client.maintain() == 0
    assert not c.upstream.sessions


@pytest.mark.parametrize(
    "flag",
    [
        "parent_thread_id",
        "forked_from_thread_id",
        "subagent_kind",
        "agent_id",
        "agent_type",
    ],
)
def test_codex_metadata_and_hook_exclude_delegates(flag):
    thread, turn = uid(), uid()
    meta = dict(session_id=thread, thread_id=thread, turn_id=turn)
    params = {
        "_meta": {
            "x-codex-turn-metadata": meta,
            "callId": "exec-1",
            "threadId": thread,
            "sessionId": thread,
        },
        "args": {},
        "name": "hindsight_status",
    }
    assert invocation("codex", params, {})["session"] == thread
    meta[flag] = "subagent"
    with pytest.raises(Refused):
        invocation("codex", params, {})
    with pytest.raises(Refused):
        event(
            "codex",
            dict(
                hook_event_name="UserPromptSubmit",
                session_id=thread,
                turn_id=turn,
                prompt="Never store this",
                **{flag: "child"},
            ),
            {},
        )


def test_exec_trigger_is_not_an_interactive_prompt():
    sid = uid()
    params = {
        "_meta": {
            "x-codex-turn-metadata": dict(
                session_id=sid,
                thread_id=sid,
                turn_id=uid(),
                thread_source="user",
                turn_trigger="exec",
            ),
            "callId": "call_1",
            "threadId": sid,
            "sessionId": sid,
        },
        "name": "hindsight_status",
        "arguments": {},
    }
    with pytest.raises(Refused):
        invocation("codex", params, {})
    params["_meta"]["x-codex-turn-metadata"]["turn_trigger"] = "user"
    assert invocation("codex", params, {})["session"] == sid


def test_claude_scope_and_content_projection():
    thread = uid()
    env = {"CLAUDE_CODE_SESSION_ID": thread}
    data = dict(
        hook_event_name="PreToolUse",
        session_id=thread,
        prompt_id=uid(),
        mcp_server={"source": "user", "name": NAME},
        tool_input={"query": TOPIC},
        tool_use_id="tool_a",
        tool_name=PREFIX + "hindsight_recall",
        transcript_path="CANARY",
        agent_id=None,
    )
    result = json.dumps(event("claude", data, env))
    assert "CANARY" not in result and TOPIC not in result
    data["mcp_server"]["source"] = "dynamic"
    with pytest.raises(Refused):
        event("claude", data, env)
    data["hook_event_name"] = "UserPromptSubmit"
    data["prompt"] = "[private] CANARY"
    projection = event("claude", data, env)
    assert projection["blocked"] and "CANARY" not in str(projection)
