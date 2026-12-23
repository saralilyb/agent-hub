"""A signed hook is the only witness for an unnamed working directory."""

import os
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from test_native_broker import Conversation, uid

from clients.native import transport
from clients.native.workspaces import Directory, Registry, Workspace
from memory_proxy.guards import Refused

GENERAL = "project-unfiled"
LIST = {"jsonrpc": "2.0", "method": "tools/list", "id": 1}


@pytest.fixture
def unfiled(tmp_path):
    c = Conversation(tmp_path.resolve(), "codex")
    c.base = c.project
    c.registry = c.client.registry = Registry(
        [Workspace.identify(c.base, GENERAL).record()], [GENERAL]
    )
    c.project = c.base / "date" / "thread"
    c.project.mkdir(parents=True)
    c.claim = Directory.observe(c.project).identity()
    try:
        yield c
    finally:
        c.ledger.close()


def request(c, **extra):
    data = dict(tool="hindsight_status", call="permit", args={}, cwd=c.claim)
    data.update(extra)
    return c.send("call", **data)


def prepared(c):
    c.start()
    c.ticket("permit", "status", {})


def test_identity_is_not_a_ticket_or_a_different_peers_right(unfiled):
    c = unfiled
    with pytest.raises(Refused):
        request(c)
    c.start()
    with pytest.raises(Refused):
        request(c)
    assert c.context().session is None
    c.ticket("permit", "status", {})
    for peer in (("codex", 101, 90), ("codex", 100, 91)):
        with pytest.raises(Refused):
            c.client.handle(
                peer,
                dict(
                    event="call",
                    session=c.sid,
                    turn=c.turn,
                    tool="hindsight_status",
                    call="permit",
                    cwd=c.claim,
                    args={},
                ),
            )
    with pytest.raises(Refused):
        request(c, cwd=Directory.observe(c.base).identity())
    assert request(c)["bank"] == GENERAL
    with pytest.raises(Refused):
        request(c)
    c.send("SessionEnd")
    with pytest.raises(Refused):
        request(c)


def test_private_and_replayed_turns_cannot_spend_a_new_ticket(unfiled):
    c = unfiled
    prepared(c)
    old = c.turn
    c.turn = uid()
    c.prompt(True)
    with pytest.raises(Refused):
        request(c)
    c.turn = uid()
    c.prompt()
    c.ticket("permit", "status", {})
    with pytest.raises(Refused):
        request(c, turn=old)
    with pytest.raises(Refused):
        request(c, session=uid())
    with pytest.raises(Refused):
        request(c, cwd=dict(c.claim, inode=True))
    assert request(c)["bank"] == GENERAL


def test_disallowed_for_project_and_other_client(tmp_path):
    for engine in ("codex", "claude"):
        path = tmp_path.resolve() / engine
        path.mkdir(mode=0o700)
        c = Conversation(path, engine)
        try:
            c.claim = Directory.observe(c.project).identity()
            prepared(c)
            with pytest.raises(Refused):
                request(c)
            assert c.context().session is None
        finally:
            c.ledger.close()


def test_pretool_must_match_startup_directory(unfiled):
    c = unfiled
    c.start()
    c.project = c.base
    c.ticket("permit", "status", {})
    with pytest.raises(Refused):
        request(c)
    assert not c.context().session


@pytest.mark.parametrize("mutation", ["moved", "nested", "denied", "symlink"])
def test_stale_identity_or_unknown_boundary_cannot_issue(
    unfiled, monkeypatch, mutation
):
    c = unfiled
    prepared(c)
    if mutation == "moved":
        c.project.rename(c.base / "other")
        c.project.mkdir()
    elif mutation == "nested":
        (c.project.parent / ".git").mkdir()
    elif mutation == "symlink":
        (c.project / ".git").symlink_to("missing")
    else:
        lstat = Path.lstat

        def no_marker(path, *args, **kwargs):
            if path == c.project / ".git":
                raise PermissionError
            return lstat(path, *args, **kwargs)

        monkeypatch.setattr(Path, "lstat", no_marker)
    with pytest.raises((OSError, Refused)):
        request(c)
    assert not c.ledger.sent_banks()


def test_unreadable_root_git_marker_is_not_absent(unfiled, monkeypatch):
    c = unfiled
    lstat = Path.lstat

    def blind(path, *args, **kwargs):
        if path == c.base / ".git":
            raise PermissionError
        return lstat(path, *args, **kwargs)

    monkeypatch.setattr(Path, "lstat", blind)
    with pytest.raises(PermissionError):
        Workspace.identify(c.base, GENERAL)


def test_late_duplicate_cannot_revoke_running_request(unfiled, monkeypatch):
    c = unfiled
    prepared(c)
    enter, release = threading.Event(), threading.Event()
    run = c.backend.execute

    def blocked(*args):
        enter.set()
        assert release.wait(5)
        return run(*args)

    monkeypatch.setattr(c.backend, "execute", blocked)
    with ThreadPoolExecutor(1) as executor:
        pending = executor.submit(request, c)
        try:
            assert enter.wait(5)
            with pytest.raises(Refused):
                request(c)
        finally:
            release.set()
        assert pending.result(timeout=5)["bank"] == GENERAL


def test_git_boundary_appears_while_call_is_queued(unfiled, monkeypatch):
    c = unfiled
    prepared(c)
    ticket = c.client._ticket
    waiting = threading.Event()

    def copied(*args):
        data = ticket(*args)
        waiting.set()
        return data

    monkeypatch.setattr(c.client, "_ticket", copied)
    ctx = c.context()
    with ThreadPoolExecutor(1) as executor:
        with ctx.io:
            pending = executor.submit(request, c)
            assert waiting.wait(5)
            (c.project / ".git").mkdir()
        with pytest.raises(Refused):
            pending.result(timeout=5)
    assert ctx.session is None


def test_inflight_identity_rechecked_before_delivery(unfiled, monkeypatch):
    c = unfiled
    prepared(c)

    def mutate(session, action, args, current):
        assert current()
        (c.project / ".git").mkdir()
        assert not current()
        return {}

    monkeypatch.setattr(c.backend, "execute", mutate)
    with pytest.raises(Refused):
        request(c)


def test_no_pwd_guess_on_denial_or_discovery_before_start(unfiled, monkeypatch):
    c = unfiled
    monkeypatch.chdir(c.project)
    monkeypatch.setenv("PWD", str(c.other))

    class Masked:
        @staticmethod
        def getcwd():
            raise PermissionError()

    monkeypatch.setattr(transport, "os", Masked)
    from clients.native import service

    monkeypatch.setattr(Masked, "uname", os.uname, raising=False)
    monkeypatch.setattr(service, "registry_for", lambda *_: ({}, c.registry))
    result = transport.dispatch(c.base, "codex", LIST)
    assert len(result["result"]["tools"]) == 4
    assert transport.working_directory(c.base, "codex") == c.claim
    assert not transport.dispatch(c.base, "claude", LIST)["result"]["tools"]
    assert not transport.dispatch(c.base, "antigravity", LIST)["result"][
        "tools"
    ]
    assert os.stat(".").st_ino == c.claim["inode"]


def test_only_recognized_unfiled_levels_before_startup(unfiled, monkeypatch):
    c = unfiled
    for folder in (c.base, c.project.parent, c.project):
        monkeypatch.chdir(folder)
        assert (
            c.registry.unfiled_identity()
            == Directory.observe(folder).identity()
        )
    deep = c.project / "deeper"
    deep.mkdir()
    for path in (deep, c.other):
        monkeypatch.chdir(path)
        assert not c.registry.unfiled_identity()
    monkeypatch.chdir(c.project)
    (c.project.parent / ".git").mkdir()
    with pytest.raises(Refused):
        c.registry.unfiled_identity()


def test_failed_discovery_does_not_break_mcp(monkeypatch, tmp_path):
    class Missing:
        @staticmethod
        def getcwd():
            raise FileNotFoundError()

    monkeypatch.setattr(transport, "os", Missing)
    result = transport.dispatch(tmp_path, "codex", LIST)
    assert result["result"]["tools"] == []
    result = transport.dispatch(tmp_path, "codex", dict(LIST, method="ping"))
    assert result["result"] == {}
