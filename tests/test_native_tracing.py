"""Only disposable homes, synthetic samples and local Unix sockets."""

import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from clients.native import config, tracing


@pytest.fixture
def home():
    # macOS has a short sun_path, and pytest adds long test names to tmp_path.
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        try:
            yield root
        finally:
            for folder, _, _ in os.walk(root):
                Path(folder).chmod(0o700)


def test_no_observer_no_side_effects(home):
    tracing.emit(home, "codex", "hindsight_retain", "ok", time.monotonic_ns())
    for invalid in (-1, 0, 301, 1.5, True, "2"):
        with pytest.raises(ValueError):
            tracing.observe(home, invalid)
    assert not list(home.iterdir())


def test_private_checks_and_exclusive_creation(home):
    home.chmod(0o755)
    with pytest.raises(PermissionError):
        tracing.observe(home, 1)
    home.chmod(0o700)
    active = home / tracing._ACTIVE
    other = home / "original"
    other.write_text("do not touch")
    active.symlink_to(other)
    with pytest.raises(FileExistsError):
        tracing.observe(home, 1)
    assert active.is_symlink() and other.read_text() == "do not touch"


def test_stale_and_invalid_packets_rejected():
    frame = tracing._FRAME.pack
    for bad in (
        b"",
        b"arbitrary raw text",
        frame(99, 0, 1, 1),
        frame(0, 99, 1, 1),
        frame(0, 0, 9, 1),
        frame(0, 0, 1, 0),
        frame(0, 0, 1, 1001),
        frame(0, 0, 1, 1) + b"extra",
    ):
        assert tracing._span(bad, 1) is None


def test_emit_rejects_other_windows_and_untrusted_endpoints(home):
    before = time.monotonic_ns()
    with tracing._listen(home, 30) as (listener, _):
        active = home / tracing._ACTIVE
        (path,) = active.iterdir()
        assert stat.S_IMODE(active.stat().st_mode) == 0o700
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        with pytest.raises(FileExistsError):
            tracing.observe(home, 1)
        listener.setblocking(False)
        start = time.monotonic_ns()
        for client, tool, verdict, when in (
            ("codex", "hindsight_recall", "ok", before),
            ("codex", "hindsight_recall", "ok", start + 99 * 10**9),
            ("codex", "hindsight_recall", "secret", start),
            ("claude", "/secret", "error", start),
            ("unknown", "hindsight_recall", "ok", start),
        ):
            tracing.emit(home, client, tool, verdict, when)
        path.chmod(0o666)
        tracing.emit(home, "claude", "hindsight_retain", "ok", start)
        with pytest.raises(BlockingIOError):
            listener.recv(64)
        path.chmod(0o600)
        tracing.emit(home, "claude", "hindsight_retain", "ok", start)
        data = listener.recv(64)
        assert len(data) == tracing._FRAME.size
        assert tracing._span(data, 30)["name"] == "project_memory.retain"
    assert not list(home.iterdir())


def test_replaced_paths_survive_cleanup(home):
    active = home / tracing._ACTIVE
    moved = home / "moved"
    with tracing._listen(home, 1):
        active.rename(moved)
        active.mkdir()
        replacement = active / next(moved.iterdir()).name
        replacement.write_text("keep this")
    assert replacement.read_text() == "keep this"


def test_bounded_capture_and_handler_restoration(monkeypatch, home):
    @contextmanager
    def fake(*_):
        class Listener:
            def settimeout(self, timeout):
                assert 0 < timeout <= 0.2

            def recv(self, size):
                return tracing._FRAME.pack(0, 0, 1, 1)

        yield Listener(), tracing._clock() + 10**9

    monkeypatch.setattr(tracing, "_listen", fake)
    previous = signal.getsignal(signal.SIGINT)
    (resource,) = tracing.observe(home, 1)["resourceSpans"]
    assert len(resource["scopeSpans"][0]["spans"]) == 256
    assert signal.getsignal(signal.SIGINT) == previous


def test_observer_stops_on_timeout(home):
    assert tracing.observe(home, 1) == {"resourceSpans": []}
    assert not list(home.iterdir())


def test_cli_interruption_cleans_up_and_only_returns_fixed_fields(home):
    program = config.stage(Path(__file__).resolve().parents[1], home)
    command = [sys.executable, "-IB", str(program), "diagnostics", "--trace"]
    active = home / tracing._ACTIVE
    with subprocess.Popen(
        [*command, "300"], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as observer:
        try:
            end = time.monotonic() + 5
            while not any(active.glob("*")):
                assert time.monotonic() < end and observer.poll() is None
                time.sleep(0.02)
            for tool, verdict in (("recall", "ok"), ("retain", "error")):
                tracing.emit(
                    home,
                    "codex",
                    "hindsight_" + tool,
                    verdict,
                    time.monotonic_ns(),
                )
            time.sleep(0.15)
            observer.send_signal(signal.SIGINT)
            output, errors = observer.communicate(timeout=5)
        finally:
            if observer.poll() is None:
                observer.terminate()
    assert observer.returncode == 0 and not errors
    assert not active.exists() and str(home).encode() not in output
    (resource,) = json.loads(output)["resourceSpans"]
    (scope,) = resource["scopeSpans"]
    spans = scope["spans"]
    assert [s["name"] for s in spans] == [
        "project_memory.recall",
        "project_memory.retain",
    ]
    assert [s["status"]["code"] for s in spans] == [1, 2]
    for key, length in (("traceId", 32), ("spanId", 16)):
        assert len({s[key] for s in spans}) == 2
        assert all(
            re.fullmatch(r"[0-9a-f]+", s[key]) and len(s[key]) == length
            for s in spans
        )
    for span in spans:
        assert span["attributes"] == [
            {"key": "client", "value": {"stringValue": "codex"}}
        ]
        assert int(span["endTimeUnixNano"]) % 10**9 == 0
        assert int(span["startTimeUnixNano"]) % 10**6 == 0
        assert int(span["endTimeUnixNano"]) > int(span["startTimeUnixNano"])
        assert "parentSpanId" not in span
