"""Read failures are retryable. Competing callers still claim once."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Barrier

import pytest
from context_stack import BANK, NOTE, Server, binding

from memory_proxy import notes
from memory_proxy.guards import Binding, Refused
from memory_proxy.ledger import Ledger


@pytest.fixture
def receipt(tmp_path):
    with closing(Ledger(tmp_path.resolve() / "ledger", create=True)) as db:
        yield db


def save(call, ledger, args=NOTE):
    bound = Binding(**dict(binding("codex", BANK), launcher="native"))
    return notes.retain(call, ledger, bound, args, 1000, 1)


def sender(server, barrier=None):
    def call(method, path, data=None):
        status, body = server(method, f"/v1/default/banks/{BANK}/{path}", data)
        if status == 404 and barrier and path.startswith("documents/"):
            # The two callers have both observed an absent document.
            barrier.wait(timeout=5)
        if status != 200:
            raise Refused(status)
        return body

    return call


@pytest.mark.parametrize("failure", [TimeoutError, Refused(502)])
def test_failed_preflight_allows_later_authorized_save(receipt, failure):
    def offline(method, path, data=None):
        assert method == "GET" and path.startswith("documents/")
        raise failure

    with pytest.raises((TimeoutError, Refused)):
        save(offline, receipt)
    assert receipt.db.execute("SELECT COUNT(*) FROM note").fetchone() == (0,)
    server = Server()
    assert save(sender(server), receipt)["stored"]
    assert save(sender(server), receipt)["stored"]
    assert len(server.ops) == 1


@pytest.mark.parametrize("submitted", [True, False])
def test_lost_post_always_requires_readback(receipt, submitted):
    server = Server()
    send = sender(server)
    posted = []

    def unreliable(method, path, data=None):
        if method == "POST":
            posted.append(path)
            if submitted:
                send(method, path, data)
            raise TimeoutError
        return send(method, path, data)

    with pytest.raises(TimeoutError):
        save(unreliable, receipt)
    server.ops.clear()  # even after an operation record expires
    result = save(unreliable, receipt)
    assert result["stored"] is result["accepted"] is submitted
    assert posted == ["memories"]


@pytest.mark.parametrize(
    "change, expected",
    [
        ({}, None),
        ({"content": "Another decision."}, 409),
        ({"request_id": "other"}, 429),
    ],
)
def test_preflight_rechecks_racing_key_body_and_quota(
    receipt, change, expected
):
    server = Server()
    synced = sender(server, Barrier(2))

    def attempt(args):
        try:
            return save(synced, receipt, args)["stored"]
        except Refused as exc:
            return exc.status

    candidates = [NOTE, dict(NOTE, **change)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, candidates))
    assert any(result is True for result in results)
    if expected is None:
        assert all(type(result) is bool for result in results)
    else:
        assert expected in results
    assert sum(method == "POST" for method, _, _ in server.calls) == 1
    assert save(sender(server), receipt, candidates[results.index(True)])[
        "stored"
    ]
    assert len(server.ops) == 1


@pytest.mark.parametrize("mismatch", [False, True])
def test_existing_document_with_absent_receipt_is_not_overwritten(
    receipt, tmp_path, mismatch
):
    server = Server()
    first = save(sender(server), receipt)
    server.ops.clear()
    with closing(Ledger(tmp_path.resolve() / "restored", create=True)) as db:
        if mismatch:
            with pytest.raises(Refused) as exc:
                save(sender(server), db, dict(NOTE, content="Different."))
            assert exc.value.status == 409
        assert save(sender(server), db) == first
    assert sum(method == "POST" for method, _, _ in server.calls) == 1
