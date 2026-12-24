"""Offline OTLP snapshots from synthetic counters and a staged CLI."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from clients.native import config, diagnostics, metrics


def sample(**extra):
    return {
        "date": "2026-12-24",
        "client": "codex",
        "action": "retain",
        "event": "attempt",
        "count": 5,
        **extra,
    }


def fix_rows(monkeypatch, rows):
    now = SimpleNamespace(time_ns=lambda: 1798110900123456789)
    monkeypatch.setattr(metrics, "time", now)
    monkeypatch.setattr(diagnostics, "summary", lambda home: rows)


def test_daily_gauge_is_content_free(monkeypatch):
    fix_rows(
        monkeypatch,
        [
            sample(
                client="claude",
                action="prompt",
                event="guidance_offered",
                date="2026-12-11",
                count=2**63 - 1,
                path="secret",
            ),
            sample(prompt="private", trace="never copy"),
        ],
    )
    data = metrics.snapshot(None)
    (resource,) = data["resourceMetrics"]
    assert resource["resource"]["attributes"] == [
        {"key": "service.name", "value": {"stringValue": "project-memory"}}
    ]
    (scope,) = resource["scopeMetrics"]
    (metric,) = scope["metrics"]
    assert metric["name"] == "project_memory.daily_events"
    older, current = metric["gauge"]["dataPoints"]
    assert older["asInt"] == str(2**63 - 1)
    assert current["asInt"] == "5"
    assert current["timeUnixNano"] == "1798070400000000000"
    assert (
        int(older["timeUnixNano"]) == 1798070400000000000 - 13 * 86400 * 10**9
    )
    labels = {
        a["key"]: a["value"]["stringValue"] for a in current["attributes"]
    }
    assert labels == {"client": "codex", "action": "retain", "event": "attempt"}
    for marker in ("secret", "private", "never copy"):
        assert marker not in json.dumps(data)


@pytest.mark.parametrize(
    "bad",
    [
        {"date": "2026-12-10"},
        {"date": "2026-12-25"},
        {"client": "/private/path"},
        {"event": "unreviewed"},
        {"action": "text"},
        {"count": True},
        {"count": 2**63},
        {"count": -1},
    ],
)
def test_unapproved_fields_cannot_be_exported(monkeypatch, bad):
    fix_rows(monkeypatch, [sample(), sample(**bad)])
    with pytest.raises(ValueError):
        metrics.snapshot(None)


def test_isolated_snapshot_is_read_only(tmp_path):
    home = tmp_path.resolve()
    home.chmod(0o700)
    program = config.stage(Path(__file__).resolve().parents[1], home)
    argv = [sys.executable, "-IB", str(program), "diagnostics"]
    db = home / "diagnostics.sqlite"
    try:
        assert json.loads(subprocess.check_output([*argv, "--otlp"])) == {
            "resourceMetrics": []
        }
        assert not db.exists()
        diagnostics.count(home, "codex", "hindsight_recall", "attempt")
        diagnostics.count(home, "claude", None, "guidance_offered")
        before = db.read_bytes()
        plain = json.loads(subprocess.check_output(argv))
        assert len(plain) == 2
        raw = subprocess.check_output([*argv, "--otlp"])
        assert len(raw.splitlines()) == 1
        (resource,) = json.loads(raw)["resourceMetrics"]
        (metric,) = resource["scopeMetrics"][0]["metrics"]
        assert len(metric["gauge"]["dataPoints"]) == len(plain)
        assert str(home).encode() not in raw
        assert db.read_bytes() == before
        result = subprocess.run(
            [*argv, "--otlp", "unexpected"], capture_output=True
        )
        assert result.returncode and not result.stdout
    finally:
        for directory, _, _ in os.walk(home):
            Path(directory).chmod(0o700)
