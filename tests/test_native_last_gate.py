"""Distinguish refused last bank checks from uncertain submissions."""

from contextlib import closing

import pytest
from context_stack import BANK, NOTE
from test_memory_banks import Admin
from test_native_broker import Conversation

from clients.native.backend import Backend
from memory_proxy import banks
from memory_proxy.guards import Refused, sha


@pytest.mark.parametrize("correction", [False, True])
@pytest.mark.parametrize(
    "failure", ["timeout", "changed", "expired", "uncertain", "submitted"]
)
def test_native_last_pin_check_and_receipt(tmp_path, correction, failure):
    c = Conversation(tmp_path.resolve(), "codex")
    with closing(c.ledger):
        admin = Admin()
        pins = banks.create(admin, BANK)
        checks, posts = 0, 0

        def send(method, path, data):
            nonlocal checks, posts
            if path.endswith("/config"):
                checks += 1
                # The optional prior document, then the candidate document,
                # then a fresh pin check before the first possible POST.
                if checks == 2 + int(correction):
                    if failure == "timeout":
                        raise TimeoutError
                    if failure == "changed":
                        return 200, {"bank_id": "other", "config": {}}
                    if failure == "expired":
                        c.time += 91
            if path.endswith(("/config", "/aliases", "?limit=1000")):
                return admin(method, path, data)
            if method == "POST":
                posts += 1
                if posts == 1 and failure == "uncertain":
                    raise TimeoutError
                if posts == 1 and failure == "submitted":
                    c.upstream(method, path, data)
                    raise TimeoutError
            return c.upstream(method, path, data)

        c.client.backend = Backend(
            c.ledger, send, "athena", lambda: c.time, pins=pins
        )
        c.start()
        args = (
            dict(NOTE, supersedes="source", kind="correction")
            if correction
            else NOTE
        )
        c.ticket("initial", "retain", args)
        with pytest.raises((TimeoutError, Refused)):
            c.call("initial", "retain", args)

        def links():
            return c.ledger.corrections(BANK, sha("source"))

        sent = failure in ("uncertain", "submitted")
        assert posts == int(sent)
        assert bool(links()) == (correction and sent)
        assert c.ledger.db.execute("SELECT COUNT(*) FROM note").fetchone() == (
            int(sent),
        )
        assert not any(links().values())
        c.ticket("authorized", "retain", args)
        receipt = c.call("authorized", "retain", args)
        assert receipt["stored"] is (failure != "uncertain")
        assert posts == 1
        if correction:
            assert links() == {
                receipt["document_id"]: (
                    receipt["content_sha256"] if receipt["stored"] else ""
                )
            }
