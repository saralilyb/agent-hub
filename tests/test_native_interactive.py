"""Exercise the same trigger labels and nested calls as desktop and iOS."""

import os
import sqlite3
import sys
import tempfile
from contextlib import closing
from pathlib import Path

import pytest
from context_stack import NOTE, TOPIC
from native_codex_fixture import codex_app_server
from test_native_broker import Conversation, uid

from clients.native import config, diagnostics, service, transport
from clients.native.protocol import NAME, encode, invocation
from memory_proxy.guards import Refused, digest


def call(sid, turn, **labels):
    return {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "id": 1,
        "params": {
            "_meta": {
                "x-codex-turn-metadata": {
                    "session_id": sid,
                    "thread_id": sid,
                    "turn_id": turn,
                    "thread_source": "user",
                    **labels,
                },
                "sessionId": sid,
                "threadId": sid,
                "callId": "call_1",
            },
            "name": "hindsight_recall",
            "arguments": {"query": TOPIC},
        },
    }


def totals(home):
    return {
        (row["client"], row["action"], row["event"]): row["count"]
        for row in diagnostics.summary(home)
    }


@pytest.mark.parametrize("trigger", ["composer", "remote_ios", "user"])
def test_human_trigger_cannot_override_origin_checks(trigger):
    sid, turn = uid(), uid()
    params = call(sid, turn, turn_trigger=trigger)["params"]
    meta = params["_meta"]
    assert invocation("codex", params, {})["session"] == sid
    info = meta["x-codex-turn-metadata"]
    for flag in (
        "agent_id",
        "parent_thread_id",
        "parent_turn_id",
        "initiating_agent_path",
        "is_sidechain",
        "forked_from_thread_id",
    ):
        for obj in (meta, info):
            obj[flag] = "other"
            with pytest.raises(Refused):
                invocation("codex", params, {})
            del obj[flag]
    for k, v in (("thread_source", "automation"), ("session_id", uid())):
        old = info[k]
        info[k] = v
        with pytest.raises(Refused):
            invocation("codex", params, {})
        info[k] = old


def test_pre_broker_labels_and_private_counts(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    home.chmod(0o700)
    assert not diagnostics.summary(home)
    assert not (home / "diagnostics.sqlite").exists()
    sid, turn = uid(), uid()
    triggers = ["exec", "reconnect", "automation", "CANARY", "", None, []]
    for trigger in triggers:
        req = call(sid, turn, turn_trigger=trigger)
        assert transport.dispatch(home, "codex", req)["result"]["isError"]
    for labels in ({"agent_type": "CANARY"}, {"thread_source": "exec"}, {}):
        req = call(sid, turn, **labels)
        assert transport.dispatch(home, "codex", req)["result"]["isError"]
    monkeypatch.setattr(transport, "working_directory", lambda *_: "/CANARY")

    huge = call(sid, turn)
    huge["params"]["arguments"] = {"query": "x" * 16000}
    assert transport.dispatch(home, "codex", huge)["result"]["isError"]

    def reject(*args):
        raise transport.NegativeReply()

    monkeypatch.setattr(transport, "exchange", reject)
    assert transport.dispatch(home, "codex", req)["result"]["isError"]

    def closed(*args):
        raise OSError("CANARY")

    monkeypatch.setattr(transport, "exchange", closed)
    assert transport.dispatch(home, "codex", req)["result"]["isError"]
    diagnostics.count(home, "CANARY", None, "attempt")
    diagnostics.count(home, "codex", "CANARY", "attempt")
    diagnostics.count(home, "claude", None, "CANARY")
    assert totals(home) == {
        ("codex", "recall", "attempt"): len(triggers) + 6,
        ("codex", "recall", "trigger_denied"): len(triggers),
        ("codex", "recall", "metadata_denied"): 2,
        ("codex", "recall", "workspace_unavailable"): 1,
        ("codex", "recall", "broker_negative"): 1,
        ("codex", "recall", "transport_error"): 2,
    }
    path = home / "diagnostics.sqlite"
    assert not path.stat().st_mode & 0o077
    for secret in (sid, turn, "CANARY", TOPIC, "call_1"):
        assert secret.encode() not in path.read_bytes()


def test_empty_read_and_independent_write_readback(tmp_path):
    home = tmp_path.resolve()
    home.chmod(0o700)
    for stored in (False, True):
        diagnostics.observe(
            home,
            "codex",
            {"event": "call", "tool": "hindsight_retain"},
            {"stored": stored, "accepted": True},
        )
    diagnostics.observe(
        home,
        "claude",
        {"event": "call", "tool": "hindsight_recall"},
        {"originals": [], "session_active": True},
    )
    assert totals(home) == {
        ("codex", "retain", "broker_result"): 2,
        ("codex", "retain", "retain_unverified"): 1,
        ("codex", "retain", "retain_verified"): 1,
        ("claude", "recall", "broker_result"): 1,
        ("claude", "recall", "active_session_read"): 1,
    }


def test_counts_age_out(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    home.chmod(0o700)
    monkeypatch.setattr(diagnostics.time, "time", lambda: 86400 * 40)
    diagnostics.count(home, "claude", None, "guidance_offered")
    monkeypatch.setattr(diagnostics.time, "time", lambda: 86400 * 53)
    assert len(diagnostics.summary(home)) == 1
    monkeypatch.setattr(diagnostics.time, "time", lambda: 86400 * 54)
    assert not diagnostics.summary(home)
    diagnostics.count(home, "codex", None, "guidance_offered")
    with closing(sqlite3.connect(home / "diagnostics.sqlite")) as db:
        assert db.execute("SELECT day FROM usage").fetchall() == [(54,)]


def test_diagnostics_failure_cannot_change_result(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    home.chmod(0o700)
    target = home / "unrelated"
    target.write_bytes(b"do not touch")
    (home / "diagnostics.sqlite").symlink_to(target)
    monkeypatch.setattr(transport, "working_directory", lambda *_: "/test")
    monkeypatch.setattr(transport, "exchange", lambda *_: {"stored": True})
    req = call(uid(), uid(), turn_trigger="composer")
    req["params"].update(name="hindsight_retain", arguments=NOTE)
    result = transport.dispatch(home, "codex", req)["result"]
    assert not result["isError"]
    diagnostics.observe(
        home, "codex", {"event": "call", "tool": "hindsight_retain"}, {}
    )
    assert target.read_bytes() == b"do not touch"
    with pytest.raises(PermissionError):
        diagnostics.summary(home)


@pytest.mark.parametrize("engine", ["codex", "claude"])
def test_receipts_and_notices_are_distinct(engine):
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        c = Conversation(home, engine)
        with (
            closing(c.ledger),
            service.endpoint(home, c.client, lambda _: c.peer),
        ):

            def send(name, **extra):
                req = dict(
                    event=name, session=c.sid, turn=c.turn, cwd=str(c.project)
                )
                req.update(extra)
                return transport.exchange(home, req, 5)

            send("SessionStart", source="startup")
            send("UserPromptSubmit", blocked=True)
            assert not totals(home)
            c.turn = uid()
            send("UserPromptSubmit", blocked=False)
            ticket = dict(
                tool="hindsight_recall", fingerprint=digest(c.subject), call="a"
            )
            send("PreToolUse", **ticket)
            result = send(
                "call",
                args=c.subject,
                turn=c.turn if engine == "codex" else None,
                tool=ticket["tool"],
                call=ticket["call"],
            )
            assert (engine, "recall", "thought_confirmed") not in totals(home)
            with pytest.raises(Refused):
                send("PostToolUse", **ticket, receipt=digest("wrong"))
            send("PostToolUse", **ticket, receipt=digest(encode(result)))
            assert totals(home) == {
                (engine, "prompt", "guidance_offered"): 1,
                (engine, "prompt", "opening_guidance"): 1,
                (engine, "recall", "post_denied"): 1,
                (engine, "recall", "turn_recalled"): 1,
                (engine, "recall", "opening_recalled"): 1,
                (engine, "recall", "turn_with_sources"): 1,
                (engine, "recall", "opening_with_sources"): 1,
                (engine, "recall", "ticket_issued"): 1,
                (engine, "recall", "broker_result"): 1,
                (engine, "recall", "active_session_read"): 1,
                (engine, "recall", "recall_with_sources"): 1,
                (engine, "recall", "receipt_confirmed"): 1,
                (engine, "recall", "thought_returned"): 1,
                (engine, "recall", "thought_confirmed"): 1,
            }
            event = dict(event="Notice", **ticket)
            diagnostics.observe(home, engine, event, {"waiting": True})
            assert (engine, "recall", "notice_ready") not in totals(home)
            diagnostics.observe(home, engine, event, {"available": True})
            assert totals(home)[engine, "recall", "notice_ready"] == 1


@pytest.mark.skipif(
    os.environ.get("RUN_NATIVE_MEMORY") != "1" or sys.platform != "darwin",
    reason="opt-in installed Mac app server and loopback synthetic model",
)
def test_desktop_wire_interactive_and_denied():
    # An omitted trigger alone misses failures specific to desktop and iOS.
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        c = Conversation(home, "codex")
        service.create(home / "roots.json", [str(c.project)])
        entry = config.stage(Path(__file__).resolve().parents[1], home)
        try:
            with (
                closing(c.ledger),
                service.endpoint(home, c.client, lambda _: c.peer),
                codex_app_server(
                    home,
                    hooks=config.registration(entry, "codex"),
                    command=config.command(entry, "mcp", "codex"),
                    server=NAME,
                    cwd=c.project,
                    nested=True,
                ) as app,
            ):
                for trigger in ("composer", "remote_ios", "exec"):
                    allowed = trigger != "exec"
                    n = len(c.upstream.sessions)
                    obs = app.turn(
                        app.start(),
                        "Choose the release ring.",
                        [("hindsight_recall", c.subject)],
                        c.upstream.marker if allowed else transport.UNAVAILABLE,
                        trigger=trigger,
                    )
                    assert obs.verified
                    assert len(c.upstream.sessions) == n + int(allowed)
                counts = totals(home)
                assert counts["codex", "recall", "trigger_denied"] == 1
                assert counts["codex", "recall", "receipt_confirmed"] == 2
        finally:
            for folder, _, _ in os.walk(home / "releases"):
                Path(folder).chmod(0o700)
