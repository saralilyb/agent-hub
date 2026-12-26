"""A checkout may change during a slow preflight, after queueing."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from threading import Event

import pytest
from context_stack import NOTE
from test_native_broker import Conversation
from test_native_roots import checkout, git, registry

from memory_proxy.guards import Refused


def test_changed_origin_while_preparing_a_save(tmp_path):
    home = tmp_path.resolve()
    c = Conversation(home, "codex")
    with closing(c.ledger):
        c.project = home / "tree"
        space = checkout(c.project, "https://example.org/test/repo.git")
        c.registry = c.client.registry = registry(space)
        c.start()
        c.ticket("example", "retain", NOTE)

        def send(method, path, data):
            if method == "GET" and "/documents/" in path:
                git(
                    c.project,
                    "config",
                    "remote.origin.url",
                    "https://example.org/test/else.git",
                )
            return c.upstream(method, path, data)

        c.backend.upstream = send
        with pytest.raises(Refused):
            c.call("example", "retain", NOTE)
        assert not any(m == "POST" for m, _, _ in c.upstream.calls)


@pytest.mark.parametrize("engine", ["codex", "claude"])
def test_named_git_boundary_while_retain_queued(tmp_path, monkeypatch, engine):
    c = Conversation(tmp_path.resolve(), engine)
    with closing(c.ledger), ThreadPoolExecutor(max_workers=1) as pool:
        c.project = c.project / "example"
        c.project.mkdir()
        c.start()
        c.ticket("tested", "retain", NOTE)
        ready = Event()
        ticket = c.client._ticket

        def waiting(*args):
            result = ticket(*args)
            ready.set()
            return result

        monkeypatch.setattr(c.client, "_ticket", waiting)
        with c.context().io:
            result = pool.submit(c.call, "tested", "retain", NOTE)
            assert ready.wait(5)
            (c.project / ".git").mkdir()
        with pytest.raises(Refused):
            result.result(timeout=5)
        assert not c.upstream.calls
