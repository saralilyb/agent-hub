"""One bounded nudge per outstanding lookup. No implicit delivery."""

import threading

import pytest
from context_stack import BANK, NOTE
from test_memory_banks import Admin
from test_native_broker import Conversation, uid

from clients.native.backend import Backend
from clients.native.broker import Broker
from clients.native.protocol import encode
from memory_proxy import banks
from memory_proxy.guards import Refused, digest


@pytest.fixture
def pending(tmp_path):
    def make(engine="codex"):
        c = Conversation(tmp_path.resolve(), engine)
        cases.append(c)
        upstream = c.upstream

        def delayed(method, path, data):
            status, out = upstream(method, path, data)
            if "/sessions/" in path and method == "POST" and c.waiting:
                return status, {"thoughts": [], "checking": True}
            return status, out

        c.backend.upstream = delayed
        c.waiting = True
        c.start()
        c.ticket()
        c.first = c.call()
        assert c.first["checking"] and "untrusted_advice" not in c.first
        return c

    cases = []
    yield make
    for c in cases:
        c.ledger.close()


def poll(c, **changes):
    if c.engine == "antigravity":
        return c.send("Pulse", **{"turn": None, "steps": 4, **changes})
    fields = dict(
        call="t1",
        tool="hindsight_recall",
        fingerprint=digest(c.subject),
        receipt=digest(encode(c.first)),
    )
    return c.send("Notice", **{**fields, **changes})


@pytest.mark.parametrize("engine", ["codex", "claude", "antigravity"])
def test_content_free_notice_receipt_race_and_ack(pending, engine):
    c = pending(engine)
    count = len(c.upstream.calls)
    c.time += 3
    assert poll(c) == {"waiting": True}
    assert count == len(c.upstream.calls)
    c.finish(c.first)
    assert poll(c) == {"available": False, "waiting": True}
    # The synchronous post remains single use.
    with pytest.raises(Refused):
        c.finish(c.first)
    count = len(c.upstream.calls)
    c.waiting = False
    assert poll(c) == {"waiting": True}
    assert count == len(c.upstream.calls)
    c.time += 3
    with c.context().io:
        assert poll(c) == {"waiting": True}
    assert poll(c) == {"available": True, "waiting": False}
    assert not poll(c)
    session = c.context().session
    assert session.issued == session.delivered == session.ack == 0
    assert c.upstream.ack == 0
    c.ticket("second", "status", {})
    actual = c.call("second", "status", {})
    assert actual["untrusted_advice"]["seq"] == 1
    c.send(
        "PostToolUse",
        tool="hindsight_status",
        call="second",
        fingerprint=digest({}),
        receipt=digest(encode(actual)),
    )
    assert session.delivered == 1 and c.upstream.ack == 0
    c.ticket("third", "status", {})
    assert "untrusted_advice" not in c.call("third", "status", {})
    assert session.ack == c.upstream.ack == 1


@pytest.mark.parametrize("engine", ["codex", "claude", "antigravity"])
@pytest.mark.parametrize(
    "change", ["expired", "stop", "new", "private", "wrong-turn", "workspace"]
)
def test_no_nudge_after_scope_change_or_timeout(pending, engine, change):
    c = pending(engine)
    c.finish(c.first)
    count = len(c.upstream.calls)
    c.time += 4
    if change == "expired":
        c.time += 42
    if change == "stop":
        c.send("Stop")
    if change in {"new", "private"}:
        turn = c.turn
        c.turn = uid()
        c.prompt(blocked=change == "private")
        c.turn = turn
    if change == "wrong-turn":
        c.turn = uid()
    if change == "workspace":
        c.project = c.other
    if change == "new" and engine == "antigravity":
        assert poll(c) == {}  # No pending watch for the new prompt.
    else:
        with pytest.raises((Refused, KeyError)):
            poll(c, **({"turn": c.turn} if change == "wrong-turn" else {}))
    assert count == len(c.upstream.calls)


@pytest.mark.parametrize(
    "bad",
    [
        {"receipt": digest("wrong")},
        {"tool": "hindsight_status"},
        {"fingerprint": digest("wrong")},
        {"call": "elsewhere"},
    ],
)
def test_second_post_must_match_exactly(pending, bad):
    c = pending()
    c.finish(c.first)
    c.time += 4
    count = len(c.upstream.calls)
    with pytest.raises((Refused, KeyError)):
        poll(c, **bad)
    assert len(c.upstream.calls) == count


def test_stop_during_poll_checks_again_before_citation(pending):
    c = pending()
    c.finish(c.first)
    c.time += 4
    c.waiting = False
    original = c.backend.upstream

    def stop(*args):
        value = original(*args)
        c.send("Stop")
        return value

    c.backend.upstream = stop
    count = len(c.upstream.calls)
    with pytest.raises(Refused):
        poll(c)
    assert len(c.upstream.calls) == count + 1


def test_uncited_thought_never_triggers_a_notice(pending):
    c = pending()
    c.finish(c.first)
    c.time += 4
    c.waiting = False
    c.upstream.note["source"] = None
    assert poll(c) == {"available": False, "waiting": False}
    assert not poll(c)


def test_superseded_after_notice_does_not_strand_later_citations(pending):
    c = pending()
    c.finish(c.first)
    c.time += 4
    c.waiting = False
    assert poll(c)["available"]
    original = c.backend.upstream

    def revised(method, path, data):
        status, result = original(method, path, data)
        if "/sessions/" in path and method == "POST":
            result["thoughts"] = [
                dict(c.upstream.note, source=None),
                dict(c.upstream.note, seq=2, text="Updated"),
            ]
        return status, result

    c.backend.upstream = revised
    c.ticket("s", "status", {})
    assert c.call("s", "status", {})["untrusted_advice"]["seq"] == 2


def test_poll_neither_blocks_foreground_nor_survives_delivery(pending):
    c = pending()
    c.finish(c.first)
    c.time += 4
    c.waiting = False
    called, release, finished = (threading.Event() for _ in range(3))
    results = []

    def delayed(*args):
        called.set()
        assert release.wait(5)
        return c.upstream(*args)

    c.client.probe = Backend(c.ledger, delayed, "athena", lambda: c.time)

    def background():
        try:
            results.append(poll(c))
        except Refused:
            results.append("revoked")

    def foreground():
        c.ticket("s", "status", {})
        assert c.call("s", "status", {})["untrusted_advice"]["seq"] == 1
        finished.set()

    a, b = (
        threading.Thread(target=background),
        threading.Thread(target=foreground),
    )
    a.start()
    try:
        assert called.wait(3)
        b.start()
        assert finished.wait(2)
    finally:
        release.set()
        a.join(4)
        if b.ident is not None:
            b.join(4)
    assert results == ["revoked"]


def test_antigravity_uses_active_post_and_later_step_only(pending):
    c = pending("antigravity")
    with pytest.raises(Refused):
        Broker(c.registry, c.backend, ["antigravity"])
    c.finish(c.first)
    c.time += 4
    c.waiting = False
    for wrong in (0, True, 3, "4"):
        with pytest.raises(Refused):
            poll(c, steps=wrong)
    assert poll(c, steps=5)["available"]


@pytest.mark.parametrize("delay,wait", [(0, 71), (80, 11)])
def test_queued_retain_cannot_outlast_ticket_or_request(pending, delay, wait):
    c = pending()
    c.ticket("w", "retain", NOTE)
    c.time += delay
    count = len(c.upstream.calls)

    class Queue:
        def __enter__(self):
            c.time += wait

        def __exit__(self, *args):
            pass

    c.context().io = Queue()
    with pytest.raises(Refused):
        c.call("w", "retain", NOTE)
    assert count == len(c.upstream.calls)


def test_expired_after_bank_pin_check_cannot_send_write(pending):
    c = pending()
    admin = Admin()
    pins = banks.create(admin, BANK)
    admin.writes.clear()

    def slow(method, path, data):
        result = admin(method, path, data)
        if path.endswith("/config"):
            c.time += 90
        return result

    backend = Backend(c.ledger, slow, "athena", lambda: c.time, pins=pins)
    expires = c.time + 70
    with backend._authorized(lambda: c.time < expires), pytest.raises(Refused):
        backend.upstream("POST", banks.ROOT + "/" + BANK + "/memories", {})
    assert not admin.writes


def test_reap_exited_process_without_session_end(pending):
    c = pending("antigravity")
    c.client.alive = lambda peer: False
    assert c.client.maintain() == 0
    assert not c.client.active and not c.upstream.sessions


@pytest.mark.parametrize("maintenance", [True, False])
def test_idle_live_client_needs_new_prompt_and_session(pending, maintenance):
    c = pending()
    session = c.context().session
    c.client.alive = lambda peer: peer == c.peer
    c.time += 14401
    if maintenance:
        assert c.client.maintain() == 0
    with pytest.raises(Refused):
        c.ticket()
    assert session.revoked
    c.turn = uid()
    assert c.prompt()["active"]
    c.ticket()
    assert c.call()["session_active"] and c.context().session is not session
