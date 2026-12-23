"""Synthetic updater and turn tests. No live plugin, network or credentials."""

import json
import subprocess
import sys
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from clients.hermes import canary, updater
from clients.hermes.canary import CanaryError, new_probe

BANK = "hermes-check-" + "a" * 24
ENDPOINT = "http://127.0.0.1:51234"
RUNTIME = updater.Runtime(
    sys.executable, "/source", "/staged", ("/original",), "b" * 40, "2.1.3",
)


class Provider:
    def __init__(self, source=None):
        self.source = source
        self.prompts = []
        self.turns = []
        self._session_link = SimpleNamespace(supported=True)
        self._writer_thread = None
        self._turn_counter = 0

    def on_turn_start(self, number, user):
        assert number == 1
        self.prompts.append(user)

    def handle_tool_call(self, name, args):
        assert name == "hindsight_recall"
        assert self.source.marker not in args["query"]
        return json.dumps({"result": self.source.marker})

    def prefetch(self, user, *, session_id):
        assert user == self.prompts[0]
        assert session_id != self.source.session_id
        assert self.source.marker not in user
        quote = self.source.messages[0]["content"]
        return f'  Source ({self.source.document_id}): "{quote}"'

    def sync_turn(self, user, reply, *, session_id, turn_author):
        assert turn_author == {"id": "fixture", "name": "Mira", "is_bot": False}
        self.turns.append((user, reply, session_id))
        if not self.prompts:
            self._turn_counter += 1


@pytest.mark.parametrize("legacy", [True, False])
def test_capture_then_fresh_recall(legacy):
    seed = new_probe(BANK, save=True)
    client = Provider()
    updater._exercise(client, seed, legacy=legacy)
    user, reply = (row["content"] for row in seed.messages)
    if legacy:
        user, reply = user.removeprefix("Mira: "), reply.removeprefix(
            "Beacon (lab): ")
    assert client.prompts == ([] if legacy else [user])
    assert client.turns == [(user, reply, seed.session_id)]

    question = replace(new_probe(BANK, save=legacy), follow_up=True)
    fresh = Provider(seed)
    updater._exercise(fresh, question, legacy=legacy, seed=seed)
    assert len(fresh.turns) == (0 if legacy else 1)
    if not legacy:
        assert fresh.prompts == [question.messages[0]["content"]]
        assert question.marker in fresh.prompts[0]


def test_fallback_before_or_during_turn():
    seed = new_probe(BANK, save=True)
    provider = Provider()
    provider._session_link.supported = False
    with pytest.raises(CanaryError, match="unsupported"):
        updater._exercise(provider, seed, legacy=False)
    assert not provider.turns
    provider._session_link.supported = True
    provider._writer_thread = object()
    with pytest.raises(CanaryError, match="fallback"):
        updater._exercise(provider, seed, legacy=False)
    assert len(provider.turns) == 1  # No retry.


def test_recall_cannot_substitute_for_thought(monkeypatch):
    seed = new_probe(BANK, save=True)
    question = replace(new_probe(BANK, save=False), follow_up=True)
    provider = Provider(seed)
    clock = iter([0, 61])
    monkeypatch.setattr(updater, "time", SimpleNamespace(
        monotonic=lambda: next(clock),
    ))
    provider.prefetch = lambda *a, **kw: f'  Source (other): "{seed.marker}"'
    with pytest.raises(CanaryError, match="no cited"):
        updater._exercise(provider, question, legacy=False, seed=seed)
    assert not provider.turns


def test_subprocess_excludes_live_profile(monkeypatch):
    probe = new_probe(BANK, save=True)
    homes = []

    def child(argv, *, env, input, cwd, **kwargs):
        assert argv[:3] == [sys.executable, "-I", "-B"]
        assert env == {"HOME": cwd, "HERMES_HOME": cwd, "TMPDIR": cwd,
                       "PATH": "/usr/bin:/bin"}
        assert not list(Path(cwd).iterdir())
        homes.append(Path(cwd))
        assert json.loads(input)["probe"]["session_id"] == probe.session_id
        if len(homes) == 2:
            raise subprocess.TimeoutExpired(["sensitive"], 120)
        return SimpleNamespace(stdout=json.dumps(probe.document_id).encode())

    monkeypatch.setattr(updater.subprocess, "run", child)
    assert updater._run(RUNTIME, probe, ENDPOINT, False) == probe
    with pytest.raises(CanaryError, match="isolated") as exc:
        updater._run(RUNTIME, probe, ENDPOINT, False)
    assert "sensitive" not in str(exc.value)
    assert len(set(homes)) == 2
    assert not any(path.exists() for path in homes)


@pytest.mark.parametrize("overrides", [
    {"bank": "shared"},
    {"endpoint": "http://external.invalid:1010"},
    {"runtime": replace(RUNTIME, protected=())},
    {"runtime": replace(RUNTIME, release="2.0.0")},
    {"idle_seconds": 0},
])
def test_refuse_before_any_io(overrides):
    kwargs = dict(bank=BANK, endpoint=ENDPOINT, runtime=RUNTIME, legacy=False)
    with pytest.raises(CanaryError):
        updater.qualify(lambda *_: pytest.fail(), **{**kwargs, **overrides})


@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("before,after", [(0, 1), (0, 2), (1, 1)])
def test_qualify_runs_once_in_an_empty_bank(monkeypatch, legacy, before, after):
    probes = []
    checked = []

    def call(method, path, payload):
        assert method == "GET" and payload is None
        if path.endswith("/stats?refresh=true"):
            return 200, {"bank_id": BANK, "total_nodes": 0,
                         "total_documents": after if probes else before,
                         "pending_operations": 0, "failed_operations": 0}
        assert path.endswith("/sessions?limit=3")
        count = 0 if legacy else len(probes)
        return 200, {"total": count, "items": [{}] * count}

    def fake_run(runtime, probe, endpoint, old, seed=None):
        assert old == legacy
        assert (not probes and not seed) or seed is probes[0]
        probes.append(probe)
        return probe

    def verify(reader, probe, **kw):
        assert reader is call and probe is probes[-1]
        assert kw.get("legacy", False) == legacy
        checked.append(probe)
        return {"document_id": probe.document_id}

    monkeypatch.setattr(updater, "_run", fake_run)
    monkeypatch.setattr(canary, "verify", verify)
    kwargs = dict(bank=BANK, endpoint=ENDPOINT, runtime=RUNTIME, legacy=legacy)
    if before or after != 1:
        with pytest.raises(CanaryError, match="bank contents"):
            updater.qualify(call, **kwargs)
        assert len(probes) == (0 if before else 2)
        return
    receipt = updater.qualify(call, **kwargs)
    seed, question = probes
    assert receipt == {"document_id": seed.document_id}
    assert seed.save and question.save == legacy
    assert question.follow_up and seed.session_id != question.session_id
    assert checked == ([seed] if legacy else probes)
