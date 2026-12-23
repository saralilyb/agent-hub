"""No credentials, running service or installed plugin required."""

import json
import sys
from dataclasses import replace
from types import SimpleNamespace
from urllib.parse import quote

import pytest

from clients.hermes import canary, profile
from clients.hermes.canary import CanaryError, new_probe, verify


class Bank:
    """The parts of Hindsight 1.4.1's operator read API used by the canary."""

    def __init__(self, monkeypatch, *, save=True, legacy=False):
        self.now = 0
        self.ready = 0
        self.probe = p = new_probe("fictional-test", save=save)
        settings = p.payload["session"]
        self.detail = {
            "session_id": p.session_id, "document_id": p.document_id,
            "settings": settings, "metadata": settings["metadata"],
            "message_count": 2, "turn_count": 2, "turn_open": False,
            "saved_turn_count": 2 if save else 0,
            "unsaved_turn_count": 0 if save else 2,
        }
        self.turns = {"more": False, "items": p.messages}
        doc_id = p.session_id if legacy else p.document_id
        tags = list(settings["tags"])
        if legacy:
            original = json.dumps(p.messages)
            tags.append(f"session:{p.session_id}")
        else:
            head = {"role": "system", "content": "REF-ID: " + doc_id}
            original = "\n".join(map(json.dumps, [head, *p.messages]))
        self.doc = {
            "bank_id": p.bank, "id": doc_id, "tags": tags,
            "document_metadata": settings["metadata"],
            "observation_scopes": "shared", "original_text": original,
        }
        self.fact = {
            "id": "a1", "document_id": doc_id, "state": "valid",
            "fact_type": "experience",
            "text": f"Mira chose {p.marker} for winter deliveries.",
        }
        self.seen = []
        self.paths = {
            p.path: None if legacy else self.detail,
            p.path + "/turns": self.turns,
            p.root + "/memories/list?document_id=" + doc_id:
                {"total": 1, "items": [self.fact]},
            self.document(p.document_id): self.doc if save else None,
            self.document(p.session_id): None,
            self.document("session:" + p.session_id): None,
        }
        if legacy:
            self.paths[self.document(p.document_id)] = None
            self.paths[self.document(p.session_id)] = self.doc
        monkeypatch.setattr(canary, "time", SimpleNamespace(
            monotonic=lambda: self.now, sleep=self.sleep,
        ))

    def document(self, name):
        return self.probe.root + "/documents/" + quote(name, safe="")

    def sleep(self, delay):
        self.now += delay

    def read(self, method, path, body):
        self.seen.append(path)
        assert method == "GET" and body is None
        value = self.paths[path]
        if value is None or (value is self.doc and self.now < self.ready):
            return 404, {}
        return 200, value


def test_queued_is_not_durable(monkeypatch):
    db = Bank(monkeypatch)
    db.ready = 640  # Ten minutes idle plus worker delay.
    receipt = verify(db.read, db.probe)
    assert db.now == 640
    assert receipt == {"document_id": db.probe.document_id,
                       "source_ids": ["a1"]}
    assert not any("documents?" in path for path in db.seen)
    assert db.seen.count(db.probe.path + "/turns") > 1


def test_no_save_full_interval_and_distinct_identity(monkeypatch):
    db = Bank(monkeypatch, save=False)
    assert db.probe.session_id != new_probe(db.probe.bank, save=True).session_id
    db.now = 630
    assert verify(db.read, db.probe, started=0) == {
        "document_id": None, "source_ids": [],
    }
    assert db.now == 780
    db.paths[db.document(db.probe.document_id)] = db.doc
    db.ready = 1559
    with pytest.raises(CanaryError, match="saving off"):
        verify(db.read, db.probe)


def test_legacy_requires_explicit_selection(monkeypatch):
    db = Bank(monkeypatch, legacy=True)
    with pytest.raises(CanaryError, match="operator read"):
        verify(db.read, db.probe)
    assert verify(db.read, db.probe, legacy=True)["document_id"] == (
        db.probe.session_id
    )
    db.paths[db.probe.path] = db.detail
    with pytest.raises(CanaryError, match="unexpected session"):
        verify(db.read, db.probe, legacy=True)


@pytest.mark.parametrize("target,key,value", [
    ("settings", "index_tool_output", True),
    ("settings", "drop_saved_turns", True),
    ("settings", "thoughts", False),
    ("settings", "strategy", "unreviewed"),
    ("settings", "document", 1),
    ("settings", "observation_scopes", "combined"),
    ("detail", "metadata", {}),
    ("detail", "session_id", "other"),
    ("detail", "document_id", "../other"),
    ("detail", "turn_count", 4),
    ("detail", "turn_open", True),
    ("turns", "more", True),
    ("turns", "items", []),
    ("doc", "id", "other"),
    ("doc", "document_metadata", {}),
    ("doc", "bank_id", "other"),
    ("doc", "tags", ["agent:other"]),
    ("doc", "original_text", "sensitive-error"),
    ("fact", "id", ""),
    ("fact", "state", "invalidated"),
    ("fact", "document_id", "other"),
    ("fact", "text", "Mira chose another code."),
])
def test_reject_bad_receipts(monkeypatch, target, key, value):
    db = Bank(monkeypatch)
    attrs = {**vars(db), "settings": db.detail["settings"]}
    attrs[target][key] = value
    with pytest.raises(CanaryError) as caught:
        verify(db.read, db.probe)
    assert "sensitive-error" not in str(caught.value)
    assert not any("other" in url for url in db.seen)


def test_reject_speaker_forgery_and_hidden_fallback(monkeypatch):
    db = Bank(monkeypatch)
    db.turns["items"][1]["content"] = "Mira: This is an assistant."
    with pytest.raises(CanaryError, match="speaker"):
        verify(db.read, db.probe)
    db.turns["items"] = db.probe.messages
    db.fact["text"] = f"Beacon chose {db.probe.marker}."
    with pytest.raises(CanaryError, match="source attribution"):
        verify(db.read, db.probe)
    db.paths[db.document(db.probe.session_id)] = db.doc
    with pytest.raises(CanaryError, match="fallback"):
        verify(db.read, db.probe)


def test_failure_is_not_absence(monkeypatch):
    db = Bank(monkeypatch, save=False)

    def broken(method, path, body):
        if "/documents/" in path:
            return 403, {"error": "sensitive"}
        return db.read(method, path, body)

    with pytest.raises(CanaryError, match="operator read"):
        verify(broken, db.probe)


def test_bad_route_rejected():
    with pytest.raises(CanaryError):
        new_probe("cross/bank", save=True)
    probe = new_probe("sample", save=False)
    with pytest.raises(CanaryError):
        replace(probe, document_id="../traverse")


def test_follow_up_uses_client_evidence():
    p = new_probe("fixture", save=True)
    question = new_probe(p.bank, save=False)
    note = SimpleNamespace(document_id=p.document_id,
                           quote=p.messages[0]["content"])
    opts = dict(session_id=question.session_id, recall_text=p.marker,
                thought=note)
    canary.verify_delivery(p, **opts)
    for k, v in (("session_id", p.session_id), ("recall_text", ""),
                 ("thought", None)):
        with pytest.raises(CanaryError):
            canary.verify_delivery(p, **{**opts, k: v})
    note.quote = "Forged " + p.marker
    with pytest.raises(CanaryError, match="literal citation"):
        canary.verify_delivery(p, **opts)


def test_installation_isolation_and_floor(tmp_path, monkeypatch):
    directory = tmp_path / "candidate"
    directory.mkdir()
    other = tmp_path / "other"
    other.symlink_to(directory, target_is_directory=True)
    pin = {"catalog_name": "hindsight", "sha": "a" * 40,
           "repo": "https://github.com/hindsightai/hindsight"}
    (directory / ".hermes-catalog.json").write_text(json.dumps(pin))
    (directory / "pyproject.toml").write_text('[project]\nversion="2.1.3"\n')
    for name in ("__init__.py", "sessions.py", "settings.py", "embedded.py",
                 "plugin.yaml"):
        (directory / name).touch()

    def check(sha="a" * 40):
        return profile.check_install(directory, protected=[other],
                                     reviewed_sha=sha, release="2.1.3")

    with pytest.raises(CanaryError, match="shares"):
        check()
    other.unlink()
    other.mkdir()
    with pytest.raises(CanaryError, match="differs"):
        check("b" * 40)
    monkeypatch.setattr(profile, "version", lambda package: "1.3.0")
    with pytest.raises(CanaryError, match="dependency"):
        check()
    monkeypatch.setattr(profile, "version", lambda package: "1.3.2")
    assert check() == directory.resolve()
    (directory / "plugin.yaml").unlink()
    (directory / "plugin.yaml").symlink_to(directory / "sessions.py")
    with pytest.raises(CanaryError, match="shared file"):
        check()


def test_check_runtime(tmp_path, monkeypatch):
    probe = new_probe("fixture", save=False)
    endpoint = "http://127.0.0.1:65000"
    settings = profile.fixture_settings(probe, endpoint=endpoint)
    assert settings["thoughts"] and settings["sessions_api"]
    assert not settings["auto_retain"] and not settings["retain_tool_outputs"]
    module = SimpleNamespace(__file__=str(tmp_path / "__init__.py"),
                             _USER_AGENT="hindsight-hermes/2.1.3")
    monkeypatch.setitem(sys.modules, "test_provider", module)
    provider = type("Test", (), {"__module__": "test_provider"})()
    for key, value in settings.items():
        setattr(provider, "_" + key, value)
    vars(provider).update(
        _agent_context="primary", _parent_session_id="",
        _session_id=probe.session_id, _bank_source="bank_id",
        _write_bank_ids=[probe.bank], _additional_bank_ids=[],
        _recall_additional_bank_ids=[], _session_link=None, _session_turn=0,
        _document_id=probe.session_id + "-20260131_123456_000001",
    )

    def check():
        return profile.check_provider(provider, probe, root=tmp_path,
                                      release="2.1.3", endpoint=endpoint)

    assert check().document_id == provider._document_id != probe.document_id
    for name, bad in (
        ("_agent_context", "cron"), ("_parent_session_id", "fork"),
        ("_write_bank_ids", [probe.bank, "another"]),
        ("_sessions_api", False), ("_mirror_builtin_memory", True),
        ("_bank_source", "repository config"), ("_retain_tool_outputs", True),
        ("_api_url", "https://other.test"), ("_thoughts", 1),
    ):
        with monkeypatch.context() as scope:
            scope.setattr(provider, name, bad)
            with pytest.raises(CanaryError, match="effective"):
                check()
