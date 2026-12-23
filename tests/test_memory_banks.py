"""No upsert, alias, changed generation or silent restore in normal use."""

import json
from types import SimpleNamespace

import pytest
from context_stack import BANK, settings, token

from memory_proxy import banks, server
from memory_proxy.guards import Refused, sha
from memory_proxy.ledger import Ledger

STAMP = "2026-12-22T00:02:03+00:00"


class Admin:
    def __init__(self):
        self.banks = {"existing": "2026-04-11T12:13:14+00:00"}
        self.cfg = {}
        self.aliases = {}
        self.sessions = []
        self.writes = []
        self.short = False
        self.fail = False

    def __call__(self, method, path, body=None):
        if method != "GET":
            self.writes.append((method, path))
        if path == banks.ROOT + "?limit=1000":
            items = [
                dict(bank_id=key, created_at=value)
                for key, value in self.banks.items()
            ]
            return 200, dict(
                banks=items, total=len(items) + int(self.short), offset=0
            )
        bank, _, rest = path.removeprefix(banks.ROOT + "/").partition("/")
        if method == "PUT":
            assert bank not in self.banks
            self.banks[bank] = STAMP
            return 200, dict(bank_id=bank)
        if rest == "aliases":
            return 200, dict(
                bank_id=bank,
                aliases=[{"alias": a} for a in self.aliases.get(bank, [])],
            )
        if rest == "config":
            if method == "PATCH":
                self.cfg[bank] = body["updates"].copy()
                if self.fail:
                    return 502, {}
            return 200, dict(bank_id=bank, config=self.cfg[bank])
        if rest.startswith("sessions?q=am-"):
            return 200, dict(total=len(self.sessions), items=self.sessions)
        return 200, {"bank_id": bank}


def test_new_bank_only_with_complete_inventory():
    api = Admin()
    with pytest.raises(Refused):
        banks.create(api, "shared")
    api.short = True
    with pytest.raises(Refused):
        banks.create(api, BANK)
    api.short = False
    api.aliases["existing"] = [BANK]
    with pytest.raises(Refused):
        banks.create(api, BANK)
    api.aliases.clear()
    assert not api.writes
    approvals = banks.create(api, BANK)
    assert approvals == {BANK: STAMP}
    assert api.cfg[BANK]["session_document"] is False
    assert api.cfg[BANK]["enable_auto_consolidation"] is True
    assert api.cfg[BANK]["session_retention_days"] == 7
    assert banks.verify(api, BANK) == approvals
    with pytest.raises(Refused):
        banks.create(api, BANK)
    assert [op for op, _ in api.writes] == ["PUT", "PATCH"]


def test_lost_patch_response_cannot_reset_bank():
    api = Admin()
    api.fail = True
    with pytest.raises(Refused):
        banks.create(api, "workbench")
    assert banks.verify(api, "workbench") == {"workbench": STAMP}
    with pytest.raises(Refused):
        banks.create(api, "workbench")
    assert len(api.writes) == 2


@pytest.mark.parametrize(
    "issue",
    ["alias", "replacement", "saving", "unreviewed", "missing", "invalid_type"],
)
def test_scoped_fails_before_data_access(issue):
    api = Admin()
    guarded = banks.scoped(api, banks.create(api, BANK))
    path = banks.ROOT + "/" + BANK + "/memories/recall"
    assert guarded("POST", path, {})[0] == 200
    api.writes.clear()
    if issue == "alias":
        api.aliases[BANK] = ["different"]
    if issue == "replacement":
        api.banks[BANK] = "2027-01-01T00:00:00+00:00"
    if issue == "saving":
        api.cfg[BANK]["session_document"] = True
    if issue == "unreviewed":
        path = path.replace(BANK, "shared")
    if issue == "missing":
        api.banks.pop(BANK)
    if issue == "invalid_type":
        api.cfg[BANK]["session_document"] = 0
    with pytest.raises(Refused):
        guarded("POST", path, {})
    assert not api.writes


def test_restore_foreign_record_quarantined(tmp_path):
    tmp_path.chmod(0o700)
    ledger = Ledger(tmp_path.resolve() / "ledger", create=True)
    try:
        api = Admin()
        pins = banks.create(api, BANK)
        api.sessions = ["am-unregistered"]
        with pytest.raises(Refused):
            banks.restored(api, pins, ledger)
        assert api.sessions
        api.sessions = []
        banks.restored(api, pins, ledger)
    finally:
        ledger.close()


def test_proxy_configuration_load_and_collisions(tmp_path, monkeypatch):
    base = tmp_path.resolve()
    base.chmod(0o700)
    policy = {
        "clients": {"legacy": {"key_sha256": sha(token())}},
        "upstream": "http://127.0.0.1:8765",
    }
    api = Admin()
    pins = banks.create(api, BANK)
    upstream_key = token()
    stock = SimpleNamespace(load_policy=lambda p: (policy, upstream_key))
    monkeypatch.setattr(server, "upstream_api", lambda url, key: api)
    examples = settings()
    config = examples.config | {"reviewed_banks": pins}
    config["issuers"] = {
        k: v for k, v in config["issuers"].items() if v["bank"] == BANK
    }
    path = base / "settings.json"
    store = base / "store"
    Ledger(store, create=True).close()

    def load():
        path.write_text(json.dumps(config))
        path.chmod(0o600)
        return server.extension(stock, "fixture", path, store)

    gateway, *_, approvals = load()
    try:
        assert approvals == pins
    finally:
        gateway.ledger.close()
    for key in (
        sha(upstream_key),
        policy["clients"]["legacy"]["key_sha256"],
        next(iter(config["issuers"])),
    ):
        config["service_sha256"] = key
        with pytest.raises(Refused):
            load()
    config["service_sha256"] = sha(token())
    config["reviewed_banks"] = {}
    with pytest.raises(Refused):
        load()
