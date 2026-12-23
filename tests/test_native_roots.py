"""Project routing across verified worktrees and independently pinned Macs."""

import os
import subprocess
from dataclasses import replace

import pytest
from context_stack import ALTERNATE, BANK
from test_memory_banks import Admin

from clients.native import remote, service
from clients.native.workspaces import (
    DOTFILES,
    DOTFILES_YUU,
    GOTSYS,
    Registry,
    Workspace,
)
from memory_proxy.guards import Refused
from memory_proxy.ledger import Ledger


def git(path, *args):
    subprocess.run(
        ["/usr/bin/git", "-C", path, *args],
        env={
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "PATH": "/usr/bin:/bin",
        },
        check=True,
        capture_output=True,
    )


def checkout(path, url, bank=BANK):
    path.mkdir(parents=True)
    git(path, "init", "-q")
    git(path, "remote", "add", "origin", url)
    return Workspace.identify(path, bank)


def registry(*spaces):
    return Registry([s.record() for s in spaces], [BANK, ALTERNATE])


@pytest.mark.parametrize("reversed_order", [True, False])
@pytest.mark.parametrize("outer_git", [True, False])
def test_nested_root_cannot_lose_or_inherit_scope(
    tmp_path, reversed_order, outer_git
):
    root = tmp_path.resolve()
    outer = (
        checkout(root / "outer", "https://example.org/test/pinned.git")
        if outer_git
        else Workspace.identify(root, BANK)
    )
    child = checkout(outer.root / "dotfiles", DOTFILES, ALTERNATE)
    reg = registry(child, outer) if reversed_order else registry(outer, child)
    nested = child.root / "deeper"
    nested.mkdir()
    assert reg.lookup(str(outer.root)) == outer
    assert reg.lookup(str(nested)) == child
    reg.lookup(str(nested)).verify()
    git(nested, "init", "-q")
    with pytest.raises(Refused):
        reg.lookup(str(nested))
    (child.root / ".git").rename(child.root / "moved")
    assert reg.lookup(str(child.root)) == child
    with pytest.raises(Refused):
        reg.lookup(str(child.root)).verify()
    moved = child.root.rename(outer.root / "relocated")
    with pytest.raises(Refused):
        reg.lookup(str(moved))
    with pytest.raises(Refused):
        registry(outer, child, replace(child, root=moved))


def test_unfiled_excludes_nested_repositories_and_non_git_overrides(tmp_path):
    root = tmp_path.resolve()
    folder = root / "conversation"
    folder.mkdir()
    a = Workspace.identify(root, BANK)
    b = Workspace.identify(folder, ALTERNATE)
    for pair in [(a, b), (b, a)]:
        with pytest.raises(Refused):
            registry(*pair)
    reg = registry(a)
    assert reg.lookup(str(folder)) == a
    git(folder, "init", "-q")
    with pytest.raises(Refused):
        reg.lookup(str(folder))


def test_two_clones_are_individually_pinned(tmp_path):
    root = tmp_path.resolve()
    a = checkout(root / "a", "https://example.org/test/repo.git")
    b = checkout(root / "b", "git@example.org:test/repo.git")
    assert a.gitdir != b.gitdir
    reg = registry(a, b)
    assert remote.projects(reg) == remote.projects(registry(a))
    other = checkout(root / "c", "git@example.org:else/repo.git")
    with pytest.raises(Refused):
        registry(a, other)
    git(b.root, "config", "remote.origin.url", DOTFILES)
    with pytest.raises(Refused):
        remote.projects(reg)
    a.verify()


def test_common_git_directory_cannot_acquire_a_second_bank(tmp_path):
    root = tmp_path.resolve()
    a = checkout(root / "a", "https://example.org/test/repo.git")
    git(
        a.root,
        "-c",
        "user.name=T",
        "-c",
        "user.email=t@example.org",
        "commit",
        "--allow-empty",
        "-m",
        "fixture",
    )
    git(a.root, "worktree", "add", "--detach", root / "b", "HEAD")
    b = Workspace.identify(root / "b", ALTERNATE)
    assert b.gitdir == a.gitdir
    with pytest.raises(Refused):
        registry(a, b)


def test_flat_transports_match_for_pairing_but_pin_exact_urls(tmp_path):
    root = tmp_path.resolve()
    a = checkout(root / "a", DOTFILES)
    b = checkout(root / "b", DOTFILES_YUU)
    c = checkout(root / "c", GOTSYS)
    assert a.origin != b.origin
    assert remote.projects(registry(a)) == remote.projects(registry(b))
    assert remote.projects(registry(b)) != remote.projects(registry(c))
    git(b.root, "config", "remote.origin.url", DOTFILES)
    with pytest.raises(Refused):
        b.verify()
    for url in [
        DOTFILES_YUU.replace("2238", "2222"),
        GOTSYS.replace("sara@", "user@"),
        GOTSYS + "?query",
        GOTSYS.replace("gotsys", "other"),
    ]:
        git(b.root, "config", "remote.origin.url", url)
        with pytest.raises(Refused):
            Workspace.identify(b.root, BANK)


def test_standalone_pins_are_distinct_and_do_not_grant_a_role(tmp_path):
    root = tmp_path.resolve()
    reg = registry(checkout(root / "a", DOTFILES))
    row = {"origin": GOTSYS, "bank": ALTERNATE}
    extra = remote.standalone(reg, [row])
    assert set(remote.projects(reg)) == {BANK}
    assert remote.projects(reg, [row], extra=extra) == extra
    both = [{"bank": BANK}, row]
    assert (
        remote.projects(reg, both, extra=extra) == remote.projects(reg) | extra
    )
    for rows in [
        [row, row],
        [row, dict(row, bank="project-test")],
        [dict(row, origin=DOTFILES_YUU)],
        [dict(row, origin="/tmp/fake")],
        [dict(row, bank=BANK)],
        [dict(row, bank="shared")],
        [dict(row, bank="workbench")],
        [dict(row, write=True)],
    ]:
        with pytest.raises(Refused):
            remote.standalone(reg, rows)
    with pytest.raises(Refused):
        remote.projects(reg, [row])
    with pytest.raises(Refused):
        remote.projects(reg, [{"bank": "project-unknown"}], extra=extra)


def test_standalone_requires_separate_bound_approval_even_after_pin(tmp_path):
    home = tmp_path.resolve()
    reg = registry(Workspace.identify(home, BANK))
    directory = home / "approved"
    directory.mkdir(mode=0o700)
    service.create(directory / (BANK + ".enroll"), {"create": BANK})
    admin = Admin()
    extra = remote.standalone(reg, [{"origin": GOTSYS, "bank": ALTERNATE}])
    pending = directory / (ALTERNATE + ".enroll")
    with pytest.raises(FileNotFoundError):
        service.enroll(home, reg, admin, extra=extra)
    assert not admin.writes
    service.create(pending, {"create": ALTERNATE, "project": extra[ALTERNATE]})
    first = service.enroll(home, reg, admin, extra=extra)
    assert set(first) == {BANK, ALTERNATE}
    assert service.enroll(home, reg, admin, extra=extra) == first
    with pytest.raises(Refused):
        service.enroll(home, reg, admin, extra={ALTERNATE: "a" * 64})
    with pytest.raises(Refused):
        service.enroll(home, reg, admin, extra={BANK: "a" * 64})
    assert sum(a == "PUT" for a, _ in admin.writes) == 2
    unrelated = checkout(home / "other", DOTFILES, ALTERNATE)
    with pytest.raises(Refused):
        service.enroll(home, registry(unrelated), admin)
    promoted = checkout(home / "local", GOTSYS, ALTERNATE)
    assert service.enroll(home, registry(promoted), admin) == {
        ALTERNATE: first[ALTERNATE]
    }


@pytest.mark.parametrize("stamp", [None, "", False])
def test_missing_creation_stamp_cannot_disable_pin(tmp_path, stamp):
    service.create(tmp_path / (BANK + ".json"), {BANK: stamp})
    admin = Admin()
    admin.banks[BANK] = "2026-12-22T00:02:03+00:00"
    with pytest.raises(Refused):
        service.existing(tmp_path, BANK, admin)


@pytest.mark.parametrize("mode", ["linked", "malformed", "plain", "wrong"])
def test_suspend_or_invalid_pairing_preserves_local_cleanup(
    tmp_path, monkeypatch, mode
):
    home = tmp_path.resolve()
    home.chmod(0o700)
    local = Workspace.identify(home, BANK)
    reg = registry(local)
    config = {"writes": ["codex"], "host": "athena"}
    monkeypatch.setattr(service, "registry_for", lambda *_: (config, reg))
    approved = home / "approved"
    approved.mkdir(mode=0o700)
    admin = Admin()
    service.create(approved / (BANK + ".enroll"), {"create": BANK})
    projects = [{"origin": GOTSYS, "bank": ALTERNATE}]
    extra = remote.standalone(reg, projects)
    request = {"create": ALTERNATE, "project": extra[ALTERNATE]}
    service.create(approved / (ALTERNATE + ".enroll"), request)
    grant = {
        "key_sha256": "a" * 64,
        "engine": "codex",
        "write": True,
        "bank": ALTERNATE,
        "project": "b" * 64 if mode == "wrong" else extra[ALTERNATE],
    }
    inventory = home / "yuu-projects.json"
    service.create(inventory, [{}] if mode == "malformed" else projects)
    service.create(home / "yuu-grants.json", [grant])
    route = remote.Route() if mode != "plain" else None
    db = home / "receipts.sqlite"
    Ledger(db, create=True).close()
    events = []
    session_calls = []

    def upstream(method, path, body=None):
        if path != f"/v1/default/banks/{ALTERNATE}/sessions/session":
            return admin(method, path, body)
        session_calls.append(method)
        if method == "DELETE":
            return 204, {}
        if "DELETE" in session_calls:
            return 404, {}
        return 200, {
            "session_id": "session",
            "message_count": 1,
            "settings": {"document": False},
            "saved_turn_count": 0,
        }

    def run(folder, broker, identify, link):
        assert broker.registry.lookup(str(home)) == local
        assert link is route
        if mode == "linked":
            assert link.projects == extra
            assert link.grants == {"a" * 64: ("codex", ALTERNATE, True)}
        elif link:
            assert not link.grants
        events.append(broker.backend.ledger.sent_banks())
        assert not broker.maintain(
            filter_pending=link.cleanup if link else None
        )
        assert not broker.backend.ledger.pending(10)

    monkeypatch.setattr(service, "serve_local", run)
    service.attach(home, upstream, upstream, route)
    assert events == [set()]
    assert (ALTERNATE in admin.banks) == (mode == "linked")
    if mode == "linked":
        ledger = Ledger(db)
        try:
            ledger.open("session", "thread", ALTERNATE, 3)
            ledger.mark_sent("session", 1)
        finally:
            ledger.close()
        inventory.write_text("malformed")
        mode = "malformed"
        service.attach(home, upstream, upstream, route)
        assert events[-1] == {ALTERNATE}
        assert session_calls == ["GET", "DELETE", "GET"]
        route = None
        service.attach(home, upstream, upstream)
        assert session_calls == ["GET", "DELETE", "GET"]
        assert events == [set(), {ALTERNATE}, {ALTERNATE}]
        assert sum(a == "PUT" for a, _ in admin.writes) == 2
