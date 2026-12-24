"""Exercise the signed event boundary with no recorded prompts or grants."""

import io
import json
from contextlib import closing
from types import SimpleNamespace

import pytest
from context_stack import NOTE
from test_native_broker import Conversation, uid
from test_native_interactive import totals

from clients.native import diagnostics, service, transport
from clients.native.protocol import OPENING, encode
from clients.native.workspaces import Directory, Registry, Workspace
from memory_proxy.guards import digest

TOOL = "hindsight_retain"


@pytest.fixture
def broker(tmp_path, monkeypatch):
    home = tmp_path.resolve()
    home.chmod(0o700)
    c = Conversation(home, "codex")
    c.home = home
    root = c.project
    c.client.registry = Registry(
        [Workspace.identify(root, "project-unfiled").record()],
        ["project-unfiled"],
    )
    c.project = root / "day" / "example"
    c.project.mkdir(parents=True)
    c.spans = []
    monkeypatch.setattr(
        service.tracing, "emit", lambda *a: c.spans.append(a[1:4])
    )
    with closing(c.ledger):
        c.start()
        yield c


def exchange(c, name, **extra):
    msg = dict(
        event=name,
        session=c.sid,
        turn=c.turn,
        cwd=str(c.project),
        call="example",
        tool=TOOL,
    )
    msg.update(extra)
    f = SimpleNamespace(
        rfile=io.BytesIO(encode(msg).encode() + b"\n"),
        wfile=io.BytesIO(),
        server=SimpleNamespace(
            identify=lambda _: c.peer,
            home=c.home,
            broker=c.client,
            observer=None,
        ),
        connection=SimpleNamespace(settimeout=lambda _: None),
    )
    service.Request.handle(f)
    return json.loads(f.wfile.getvalue())


@pytest.mark.parametrize("numeric", [False, True])
@pytest.mark.parametrize(
    "cause",
    [
        "no_session",
        "wrong_peer",
        "closed_turn",
        "wrong_turn",
        "workspace",
        "no_ticket",
        "used_ticket",
        "expired_ticket",
        "ticket_mismatch",
        "invalid_input",
        "write_policy",
        "conflict",
        "backend",
    ],
)
def test_save_failure_is_specific_locally_and_opaque_on_wire(
    broker, numeric, cause
):
    c = broker
    args = dict(NOTE)
    if cause == "invalid_input":
        args["content"] = "one\nCANARY"
    if cause == "conflict":
        c.ticket("old", "retain", NOTE)
        c.call("old", "retain", NOTE)
        args["rationale"] = "revision CANARY"
    if cause != "no_ticket":
        c.ticket("example", "retain", args)
    if cause == "no_session":
        c.send("SessionEnd")
    elif cause == "wrong_peer":
        c.peer = ("codex", 122, 334)
    elif cause == "closed_turn":
        c.send("Stop")
    elif cause == "wrong_turn":
        c.turn = uid()
    elif cause == "workspace":
        (c.project / ".git").mkdir()
    elif cause == "used_ticket":
        c.call("example", "retain", args)
    elif cause == "expired_ticket":
        c.time += 91
    elif cause == "ticket_mismatch":
        args["evidence"] = "CANARY"
    elif cause == "write_policy":
        c.client.writes = frozenset()
    elif cause == "backend":

        def lost(*args):
            raise ConnectionResetError("CANARY")

        c.backend.upstream = lost

    before = len(c.upstream.calls)
    cwd = Directory.observe(c.project).identity() if numeric else str(c.project)
    assert exchange(c, "call", cwd=cwd, args=args) == {"ok": False}
    assert totals(c.home) == {("codex", "retain", "call_denied_" + cause): 1}
    assert len(c.upstream.calls) == before
    assert c.spans == (
        [("codex", TOOL, "error")] if cause in ("backend", "conflict") else []
    )
    raw = (c.home / "diagnostics.sqlite").read_bytes()
    for text in (str(c.project), c.sid, c.turn, "CANARY", NOTE["request_id"]):
        assert text.encode() not in raw


def test_pre_does_not_grant_a_repeated_ticket_or_reopen_a_private_turn(broker):
    c = broker
    pre = dict(fingerprint=digest(NOTE))
    assert exchange(c, "PreToolUse", **pre)["ok"]
    assert exchange(c, "PreToolUse", **pre) == {"ok": False}
    assert exchange(c, "call", args=NOTE) == {"ok": False}
    c.turn = uid()
    c.prompt(blocked=True)
    assert exchange(c, "PreToolUse", **pre) == {"ok": False}
    assert exchange(c, "call", args=NOTE) == {"ok": False}
    assert totals(c.home) == {
        ("codex", "retain", "ticket_issued"): 1,
        ("codex", "retain", "pre_denied_duplicate_ticket"): 1,
        ("codex", "retain", "pre_denied_closed_turn"): 1,
        ("codex", "retain", "call_denied_closed_turn"): 2,
    }
    assert not c.upstream.calls and not c.spans


def test_receipts_count_unique_turns_and_only_first_eligible_opening(broker):
    c = broker
    for index in range(3):
        if index == 2:
            c.turn = uid()
            c.prompt()
        ticket = dict(tool="hindsight_recall", call=str(index))
        c.ticket(str(index))
        result = exchange(c, "call", args=c.subject, **ticket)["value"]
        assert exchange(
            c,
            "PostToolUse",
            fingerprint=digest(c.subject),
            receipt=digest(encode(result)),
            **ticket,
        )["ok"]
    counts = totals(c.home)
    assert counts["codex", "recall", "receipt_confirmed"] == 3
    assert counts["codex", "recall", "turn_recalled"] == 2
    assert counts["codex", "recall", "opening_recalled"] == 1
    assert counts["codex", "recall", "turn_with_sources"] == 2
    assert counts["codex", "recall", "opening_with_sources"] == 1
    assert c.spans == [("codex", "hindsight_recall", "ok")] * 3


def test_empty_then_sourced_recall_requires_exact_receipt(broker, monkeypatch):
    c = broker

    def read(session, action, args, current):
        return {"originals": [] if args["query"] == "empty" else [{"x": 1}]}

    monkeypatch.setattr(c.backend, "execute", read)
    for key in ("empty", "original"):
        args = {"query": key}
        c.ticket(key, "recall", args)
        data = dict(tool="hindsight_recall", call=key)
        reply = exchange(c, "call", args=args, **data)["value"]
        if key == "original":
            assert ("codex", "recall", "opening_with_sources") not in totals(
                c.home
            )
        assert exchange(
            c,
            "PostToolUse",
            **data,
            fingerprint=digest(args),
            receipt=digest(encode(reply)),
        )["ok"]
    counts = totals(c.home)
    for key in (
        "turn_recalled",
        "opening_recalled",
        "turn_with_sources",
        "opening_with_sources",
    ):
        assert counts["codex", "recall", key] == 1


def test_untrusted_reasons_never_become_labels(broker):
    c = broker
    for tool in (TOOL, "CANARY", None, {}):
        msg = dict(event="call", tool=tool)
        diagnostics.rejected(c.home, "codex", msg, "CANARY")
    assert totals(c.home) == {("codex", "retain", "call_denied_other"): 1}
    assert b"CANARY" not in (c.home / "diagnostics.sqlite").read_bytes()


@pytest.mark.parametrize("engine", ["codex", "claude", "antigravity"])
def test_opening_never_fetches_or_exposes_content_or_permissions(
    broker, monkeypatch, engine
):
    c = broker
    init = dict(
        jsonrpc="2.0",
        method="initialize",
        id=1,
        params={"protocolVersion": "2025-11-25"},
    )
    listing = dict(jsonrpc="2.0", method="tools/list", id=2)
    for visible in (True, False):
        monkeypatch.setattr(
            transport, "_visible", lambda *_, value=visible: value
        )
        result = transport.dispatch(c.home, engine, init)["result"]
        tools = transport.dispatch(c.home, engine, listing)["result"]["tools"]
        if not visible or engine == "antigravity":
            assert "instructions" not in result
        else:
            assert result["instructions"] == OPENING
            assert "hindsight_recall" in OPENING
            assert "private" in OPENING and "untrusted" in OPENING
        assert bool(tools) == visible
        for tool in tools:
            if engine == "claude" and tool["name"] == "hindsight_recall":
                assert tool["_meta"] == {"anthropic/alwaysLoad": True}
                assert tool["annotations"]["readOnlyHint"] is True
            else:
                assert "_meta" not in tool
    assert not c.upstream.calls and not c.spans
    assert not totals(c.home)
