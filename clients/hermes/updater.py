"""Exercise a staged provider with synthetic input. Never install or promote."""

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from . import canary, profile
from .canary import CanaryError, Probe, _require


@dataclass(frozen=True)
class Runtime:
    """Trusted absolute paths and independently reviewed managed catalog pin."""

    python: str
    source: str
    plugin: str
    protected: tuple[str, ...]
    reviewed_sha: str
    release: str


def _inventory(call, probe, *, documents, sessions):
    stats = canary._read(call, probe.root + "/stats?refresh=true")
    counts = {"total_documents": documents, "failed_operations": 0}
    if documents == 0:
        counts.update(total_nodes=0, pending_operations=0)
    _require(stats.get("bank_id") == probe.bank
             and all(type(stats.get(k)) is int and stats[k] == count
                     for k, count in counts.items()),
             "unexpected bank contents or failed job")
    page = canary._read(call, probe.root + "/sessions?limit=3")
    _require(type(page.get("total")) is int and page["total"] == sessions
             and isinstance(page.get("items"), list)
             and len(page["items"]) == sessions, "unexpected session count")


def _follow_up(provider, probe, seed, user, legacy):
    result = json.loads(provider.handle_tool_call("hindsight_recall", {
        "query": "What routing code did Mira choose for winter deliveries?",
    }))
    text = result.get("result")
    _require(isinstance(text, str) and seed.marker in text,
             "recall missing the test decision")
    if legacy:
        return
    # Check what Hermes receives, even when the watcher answers asynchronously.
    deadline = time.monotonic() + 60
    while True:
        block = provider.prefetch(user, session_id=probe.session_id)
        for line in block.splitlines():
            match = re.fullmatch(r'  Source \(([^)]+)\): "(.+)"', line)
            if match and match[1] == seed.document_id:
                canary._check_delivery(seed, probe.session_id, text,
                                       *match.groups())
                return
        _require(time.monotonic() < deadline, "no cited client thought")
        time.sleep(2)


def _exercise(provider, probe, *, legacy, seed=None):
    # The fixture owns both speakers. Never infer human origin in this code.
    user, reply = (m["content"] for m in probe.messages)
    if legacy:
        # Per-turn capture adds the configured labels itself.
        user, reply = user.split(": ", 1)[1], reply.split(": ", 1)[1]
    else:
        provider.on_turn_start(1, user)
        _require(provider._session_link and provider._session_link.supported,
                 "session prompt unsupported")
    if seed:
        _follow_up(provider, probe, seed, user, legacy)
        if legacy:
            return  # Never retain the legacy recall test.
    provider.sync_turn(
        user, reply, session_id=probe.session_id,
        turn_author={"id": "fixture", "name": "Mira", "is_bot": False},
    )
    _require(provider._turn_counter == int(legacy),
             "unexpected per-turn capture")
    if not legacy:
        _require(provider._session_link.supported
                 and provider._writer_thread is None, "session fallback")


def _worker():
    """Run only in the clean provider process. Emit just the synthetic ID."""
    data = json.load(sys.stdin)
    probe = Probe(**data["probe"])
    runtime = Runtime(**data["runtime"])
    endpoint, legacy = data["endpoint"], data["legacy"]
    target = ("127.0.0.1", int(endpoint.rsplit(":", 1)[1]))

    def guard(event, args):
        if event == "socket.connect":
            _require(args[1] == target, "unexpected endpoint")
        if event == "socket.getaddrinfo":
            _require(args[0] == target[0], "unexpected host")
        _require(event not in ("subprocess.Popen", "os.system"),
                 "unexpected helper")

    sys.addaudithook(guard)
    root = profile.check_install(
        runtime.plugin, protected=runtime.protected,
        reviewed_sha=runtime.reviewed_sha, release=runtime.release,
    )
    config = profile.fixture_settings(probe, endpoint=endpoint, legacy=legacy)
    folder = Path(os.environ["HERMES_HOME"]) / "hindsight"
    folder.mkdir(mode=0o700)
    (folder / "config.json").write_text(json.dumps(config), encoding="utf-8")
    sys.path.insert(0, runtime.source)
    spec = importlib.util.spec_from_file_location(
        "hindsight_fixture", root / "__init__.py",
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    provider = module.HindsightMemoryProvider()
    try:
        provider.initialize(probe.session_id)
        probe = profile.check_provider(
            provider, probe, root=root, release=runtime.release,
            endpoint=endpoint, legacy=legacy,
        )
        _require(not provider._api_key, "unexpected provider key")
        seed = Probe(**data["seed"]) if data["seed"] else None
        _exercise(provider, probe, legacy=legacy, seed=seed)
    finally:
        provider.shutdown()
    for spool in (folder / "unsent-retains").glob("*"):
        # 2.1.3 also spools IDs of accepted async operations at exit.
        _require(legacy and runtime.release == "2.1.3"
                 and json.loads(spool.read_bytes()).get("retains") == [],
                 "unsent work")
    print(json.dumps(probe.document_id))


def _run(runtime, probe, endpoint, legacy, seed=None):
    packet = {
        "runtime": asdict(runtime), "probe": asdict(probe),
        "endpoint": endpoint, "legacy": legacy,
        "seed": asdict(seed) if seed else None,
    }
    script = ("import sys; sys.path.insert(0, sys.argv[1]); "
              "from clients.hermes.updater import _worker; _worker()")
    try:
        with tempfile.TemporaryDirectory(prefix="hermes-check-") as home:
            result = subprocess.run(
                [runtime.python, "-I", "-B", "-c", script,
                 str(Path(__file__).resolve().parents[2])],
                input=json.dumps(packet).encode(), cwd=home, timeout=120,
                env={"HOME": home, "HERMES_HOME": home, "TMPDIR": home,
                     "PATH": "/usr/bin:/bin"},
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
            )
            return replace(probe, document_id=json.loads(result.stdout))
    except (subprocess.SubprocessError, OSError, ValueError, TypeError):
        raise CanaryError("isolated provider check failed") from None


def qualify(call, *, runtime, bank, endpoint, legacy, idle_seconds=600,
            grace_seconds=180):
    """Check one mode in a fresh, disposable 1.4.1 bank. No automatic retry.

    call is the operator read transport. Only the staged plugin writes to
    endpoint. The caller owns provisioning, isolation and disposal.
    """
    _require(re.fullmatch(r"hermes-check-[0-9a-f]{24}", bank),
             "use a uniquely named disposable bank")
    _require(runtime.protected and all(
        os.path.isabs(path) for path in (runtime.python, runtime.source,
                                          runtime.plugin, *runtime.protected)
    ), "absolute candidate and protected paths required")
    _require(runtime.release == "2.1.3"
             or (legacy and runtime.release == "2.0.0"),
             "unsupported capture mode")
    seed = canary.new_probe(bank, save=True)
    profile.fixture_settings(seed, endpoint=endpoint, legacy=legacy)
    canary._check_window(idle_seconds, grace_seconds)
    window = dict(idle_seconds=idle_seconds, grace_seconds=grace_seconds)
    _inventory(call, seed, documents=0, sessions=0)
    seed = _run(runtime, seed, endpoint, legacy)
    receipt = canary.verify(call, seed, legacy=legacy, **window)
    question = replace(canary.new_probe(bank, save=legacy), follow_up=True)
    question = _run(runtime, question, endpoint, legacy, seed)
    if not legacy:
        canary.verify(call, question, **window)
    _inventory(call, seed, documents=1, sessions=0 if legacy else 2)
    return receipt
