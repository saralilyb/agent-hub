"""Synthetic credential store only. Never access the user's real Keychain."""

import ctypes as c
import sys
from types import SimpleNamespace

import pytest
from context_stack import BANK, token

from clients.native import keychain, pairing, remote, remote_client, service
from clients.native.workspaces import Registry, Workspace
from memory_proxy.guards import Refused, sha
from memory_proxy.ledger import Ledger

HOST = "athena.example.ts.net"


class Store:
    def __init__(self):
        self.items = {}

    def create(self, host, grant, secret):
        name = keychain.account(host, grant)
        assert name not in self.items
        self.items[name] = secret

    def get(self, host, grant):
        return self.items[keychain.account(host, grant)]


@pytest.fixture
def client(tmp_path, monkeypatch):
    h = tmp_path.resolve()
    h.chmod(0o700)
    folder = h / "test"
    folder.mkdir()
    roots = [Workspace.identify(folder, BANK).record()]
    cfg = dict(roots=roots, banks=[BANK], writes=["codex"], host="yuu")
    service.create(h / "roots.json", [str(folder)])
    service.create(h / "policy.json", cfg)
    store = Store()
    monkeypatch.setattr(pairing, "Keychain", lambda: store)
    monkeypatch.setattr(
        service.os, "uname", lambda: SimpleNamespace(nodename="yuu.local")
    )
    ids = remote.projects(Registry(roots, [BANK]))
    role = dict(engine="codex", bank=BANK, write=True, project=ids[BANK])
    return SimpleNamespace(home=h, ids=ids, store=store, role=role)


def test_exclusive_enrollment_writes_only_non_secret_manifest(client):
    x = client
    grants = pairing.enroll_yuu(x.home, HOST, [x.role])
    (key,) = x.store.items.values()
    assert grants == [dict(x.role, key_sha256=sha(key))]
    manifest = service.read(x.home / "athena.json")
    assert service.read(x.home / "pairing.attempt") == manifest
    for path in x.home.iterdir():
        if path.is_file():
            assert key not in path.read_text()
    with pytest.raises(Refused):
        pairing.enroll_yuu(x.home, HOST, [x.role])
    assert len(x.store.items) == 1
    ledger = Ledger(x.home / "receipts.sqlite", create=True)
    try:
        link = remote_client.connect(
            ledger, manifest, x.ids, ["codex"], x.store
        )
        session = link.open("codex", "unused", BANK, True)
        assert session.key == key and key not in repr(session)
        for variant in (
            dict(manifest, host="athena.other.ts.net"),
            dict(manifest, grants=[dict(grants[0], write=False)]),
        ):
            with pytest.raises(KeyError):
                remote_client.connect(
                    ledger, variant, x.ids, ["codex"], x.store
                )
        x.store.items[keychain.account(HOST, grants[0])] = token()
        with pytest.raises(Refused):
            remote_client.connect(ledger, manifest, x.ids, ["codex"], x.store)
    finally:
        ledger.close()


def test_wrong_project_fails_before_enrollment(client):
    x = client
    for row in (
        dict(x.role, project=token()),
        dict(x.role, engine="antigravity"),
    ):
        with pytest.raises(Refused):
            pairing.enroll_yuu(x.home, HOST, [row])
    assert not (x.home / "pairing.attempt").exists()
    assert not x.store.items


def test_failed_keychain_add_cannot_be_retried_blindly(client, monkeypatch):
    x = client

    def failed(*args):
        raise Refused()

    monkeypatch.setattr(x.store, "create", failed)
    with pytest.raises(Refused):
        pairing.enroll_yuu(x.home, HOST, [x.role])
    assert (x.home / "pairing.attempt").exists()
    assert not (x.home / "athena.json").exists()
    with pytest.raises(Refused):
        pairing.enroll_yuu(x.home, HOST, [x.role])


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS framework types")
def test_real_core_foundation_types_but_only_fake_secitem(monkeypatch):
    # Replace both calls before constructing any query. Inspect the CF
    # dictionaries and return an in-process CFData object instead.
    secret = token()
    store = keychain.Keychain()
    p = c.c_void_p
    get = store.cf.CFDictionaryGetValue
    get.argtypes, get.restype = [p, p], p

    def value(query, prop):
        return get(query, p.in_dll(store.sec, "kSec" + prop))

    def added(query, output):
        assert output is None and value(query, "AttrAccount")
        assert value(query, "AttrService") and not value(query, "ReturnData")
        data = value(query, "ValueData")
        assert (
            c.string_at(store.pointer(data), store.length(data))
            == secret.encode()
        )
        return 0

    def found(query, result):
        assert value(query, "ReturnData") and not value(query, "ValueData")
        data = store.data(None, secret.encode(), len(secret))
        c.cast(result, c.POINTER(p))[0] = data
        return 0

    monkeypatch.setattr(store, "find", found)
    monkeypatch.setattr(store, "add", added)
    grant = dict(
        key_sha256=sha(secret),
        engine="codex",
        bank=BANK,
        write=True,
        project=token(),
    )
    store.create(HOST, grant, secret)
    assert store.get(HOST, grant) == secret
    monkeypatch.setattr(store, "add", lambda *_: -25299)
    with pytest.raises(Refused):
        store.create(HOST, grant, secret)
    monkeypatch.setattr(store, "find", lambda *_: -25300)
    with pytest.raises(Refused):
        store.get(HOST, grant)
