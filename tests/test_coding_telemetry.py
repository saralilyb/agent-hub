"""Synthetic, offline OTLP diagnostics. The only network is loopback."""

import http.client
import json
import stat
import sys
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from clients import telemetry as otel  # noqa: E402
from clients.telemetry import projection, storage  # noqa: E402

MARK = "PRIVATE_SENTINEL"
TRACE = "ac" * 16


def span(index, name, parent=None, **attrs):
    source = {
        "traceId": TRACE,
        "spanId": f"{index:016x}",
        "name": name,
        "startTimeUnixNano": "1000000",
        "endTimeUnixNano": "4000000",
        "status": {"code": 0, "message": MARK},
        "events": [{"name": MARK}],
        "attributes": [
            {"key": "thread.id", "value": {"stringValue": MARK}},
            {"key": "thread.id", "value": {"intValue": "321"}},
            {"key": "tool_input", "value": {"stringValue": MARK}},
        ],
    }
    if parent:
        source["parentSpanId"] = f"{parent:016x}"
    for key, value in attrs.items():
        kind = "boolValue" if type(value) is bool else "intValue"
        source["attributes"].append({"key": key, "value": {kind: value}})
    return source


def batch(*spans):
    resource = {
        "resource": {"attributes": [{"key": "service.name",
                                     "value": {"stringValue": MARK}}]},
        "scopeSpans": [{"scope": {"name": MARK}, "spans": list(spans)}],
    }
    return {"resourceSpans": [resource]}


def send(endpoint, payload, media="application/json"):
    url = urlsplit(endpoint)
    with closing(http.client.HTTPConnection(
        url.hostname, url.port, timeout=4,
    )) as c:
        data = payload if isinstance(payload, str) else json.dumps(payload)
        c.request("POST", url.path, data, {"Content-Type": media})
        reply = c.getresponse()
        assert MARK.encode() not in reply.read()
        return reply.status


def test_credential_free_child_settings():
    url = f"http://127.0.0.1:59999/{TRACE}/v1/traces"
    assert otel.launch_options("claude", None) == ([], {})
    args, env = otel.launch_options("codex", url)
    assert env == {} and all(arg == "-c" for arg in args[::2])
    assert "otel.log_user_prompt=false" in args and url in args[-1]
    args, env = otel.launch_options("claude", url)
    assert not args and env["OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"] == url
    assert env["OTEL_LOG_TOOL_CONTENT"] == "0"
    assert env["OTEL_LOGS_EXPORTER"] == env["OTEL_METRICS_EXPORTER"] == "none"
    for bad in (url.replace("127.0.0.1", "localhost"),
                url.replace("59999", "65536"), url + '"', url + "?x"):
        with pytest.raises(ValueError):
            otel.launch_options("claude", bad)
    with pytest.raises(ValueError):
        otel.launch_options("antigravity", url)
    with pytest.raises(ValueError), otel.capture(
        host="laptop", engine="unknown", launcher="cli"
    ):
        pass


def test_codex_filters_and_counts_once(tmp_path, capsys):
    turn = span(1, "session_task.turn", **{
        "codex.turn.token_usage.input_tokens": "1024",
        "codex.turn.token_usage.output_tokens": "6",
    })
    tool = span(4, "dispatch_tool_call_with_state", 3)
    call = span(2, "stream_request", 1)
    with otel.capture(host="workstation", engine="codex", launcher="cli",
                      version="0.179.0") as record:
        url = record.endpoint
        assert send(url, batch(tool, tool, call)) == 200
        assert send(url, batch(tool)) == 200
        assert record.report()["linked_tools"] == 0
        assert send(url, batch(
            turn, span(3, MARK, 1),
            span(5, "model_client.stream_responses_api", 2),
            span(6, "model_client.stream_responses_websocket", 2),
        )) == 200
    result = record.report()
    assert result["turns"] == result["linked_models"] == 1
    assert result["linked_tools"] == result["tool_calls"] == 1
    assert result["model_requests"] == result["model_unknown"] == 1
    assert result["tool_unknown"] == 1 and result["tool_ms"] == 3
    assert result["input_tokens"] == 1024 and result["output_tokens"] == 6
    assert result["received"] == 8 and result["duplicates"] == 2
    assert result["filtered"] == 3 and result["last_seen"] > 0
    assert not record.endpoint and not record._spans and not record._salt
    path = otel.save_summary(tmp_path.resolve(), result)
    data = path.read_text()
    assert json.loads(data) == result
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert TRACE not in data and MARK not in data
    assert "thread" not in data and MARK not in str(capsys.readouterr())
    with pytest.raises(OSError):
        send(url, batch(tool))


def test_claude_retry_status_and_foreign_parent():
    tracker = projection.Projection("workstation", "claude", "desktop", "")
    tracker.ingest(batch(
        span(1, "claude_code.interaction"),
        span(2, "claude_code.llm_request", 1, attempt=1, success=False),
        span(3, "claude_code.llm_request", 1, attempt=2, success=True,
             input_tokens=10, output_tokens=25),
        span(4, "claude_code.tool", 1),
        span(5, "claude_code.tool.execution", 4, success=False),
        span(6, "claude_code.tool.execution", 4, success=True)
        | {"traceId": "cd" * 16, "status": {"code": 2}},
        span(7, "session_task.turn"),
    ))
    result = tracker.report()
    assert result["retry_requests"] == result["model_ok"] == 1
    assert result["model_failed"] == result["linked_tools"] == 1
    assert result["linked_models"] == result["tool_failed"] == 2
    assert result["tool_calls"] == 2 and result["tool_ok"] == 0
    assert result["token_samples"] == result["turns"] == 1
    assert result["input_tokens"] == 10 and result["output_tokens"] == 25


def test_reject_disallowed_traffic_and_entire_malformed_batch(capsys):
    call = span(2, "claude_code.llm_request", 1, success=True)
    bad = [
        batch(call, call | {"endTimeUnixNano": "0"}),
        batch(call, call | {"spanId": "00" * 8}),
        batch(call, call | {"traceId": "not an id"}),
        batch(call, call | {"status": {"code": 2}}),
        batch(call, span(1, "claude_code.llm_request", input_tokens=-1,
                         output_tokens=9)),
        batch(call, span(1, "claude_code.llm_request", success=1)),
        batch(call, call | {"parentSpanId": call["spanId"]}),
        '{"resourceSpans":[],"resourceSpans":[]}',
        '{"resourceSpans":[],"bad":NaN}',
        "{" + MARK,
    ]
    with otel.capture(host="laptop", engine="claude", launcher="cli") as t:
        for payload in bad:
            assert send(t.endpoint, payload) == 400
        assert send(t.endpoint + "/" + MARK, batch(call)) == 404
        assert send(t.endpoint, batch(call), "application/protobuf") == 400
        assert t.report()["received"] == 0
        assert send(t.endpoint, batch(call)) == 200
        assert t.report()["received"] == 1
        assert t.report()["rejected"] == len(bad) + 2
    assert MARK not in str(capsys.readouterr())


def test_summary_schema_expiry_and_file_guards(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    report = projection.Projection("laptop", "codex", "t3", "").report()
    for update in ({"raw": MARK}, {"turns": MARK}, {"host": "/private"},
                   {"launcher": "untrusted"}, {"engine": "worker"}):
        with pytest.raises(ValueError):
            otel.save_summary(root, report | update)
    folder = root / "new"
    folder.mkdir(mode=0o700)
    link = root / "link"
    link.symlink_to(folder)
    with pytest.raises(ValueError):
        otel.save_summary(link, report)
    folder.chmod(0o755)
    with pytest.raises(PermissionError):
        otel.save_summary(folder, report)
    monkeypatch.setattr(storage.time, "time", lambda: 1700000000)
    old = otel.save_summary(root, report)
    unrelated = root / "keep"
    unrelated.write_text("outside")
    t = 1700000000 + storage.RETENTION
    monkeypatch.setattr(storage.time, "time", lambda: t - 1)
    assert otel.prune_summaries(root) == 0
    monkeypatch.setattr(storage.time, "time", lambda: t)
    recent = otel.save_summary(root, report)
    assert recent.exists() and not old.exists()
    old.symlink_to(unrelated)
    with pytest.raises(PermissionError):
        otel.prune_summaries(root)
    assert unrelated.read_text() == "outside"


def test_weekly_digest_is_read_only_and_bound_to_source(tmp_path, monkeypatch):
    root = tmp_path.resolve()
    base = 1700000000
    now = base
    monkeypatch.setattr(storage.time, "time", lambda: now)
    tracking = projection.Projection("laptop", "claude", "cli", "")
    stale = otel.save_summary(root, tracking.report())
    now += 7 * 86400
    otel.save_summary(root, tracking.report())
    turn = span(1, "claude_code.interaction")
    tracking.ingest(batch(turn, turn))
    tracking.reject()
    current = otel.save_summary(root, tracking.report())
    other = projection.Projection("laptop", "codex", "cli", "").report()
    otel.save_summary(root, other)
    bad = otel.save_summary(root, other)
    bad.write_text(json.dumps(other | {"raw": MARK}))
    symlink = otel.save_summary(root, other)
    symlink.unlink()
    symlink.symlink_to(current)
    (root / "unrelated").write_text(MARK)

    digest = otel.weekly_digest(root)
    assert MARK not in str(digest) and digest["invalid"] == 2
    claude, codex = digest["sources"]
    assert claude["engine"] == "claude" and claude["launches"] == 2
    assert claude["turns"] == claude["no_turn"] == claude["no_events"] == 1
    assert claude["rejection_rate"] == claude["duplicate_rate"] == 0.5
    assert claude["last_seen"] == now
    assert codex["engine"] == "codex" and codex["launches"] == 1
    assert codex["rejection_rate"] is None and codex["duplicate_rate"] is None
    now = base + 60 * 86400
    assert otel.weekly_digest(root) == {"days": 7, "invalid": 0, "sources": []}
    assert stale.exists() and symlink.is_symlink() and bad.exists()
