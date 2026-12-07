"""Argument-free approval telemetry for the HTML and JSON status routes."""

import json

import pytest
from starlette.testclient import TestClient
from test_hub import _base_config, hub

from approvals import ApprovalQueue


def write_events(path, events):
    path.write_text("".join(json.dumps(event) + "\n" for event in events))


def test_status_approval_metadata_and_auth(tmp_path):
    config = _base_config(tmp_path)
    path = tmp_path / "audit.jsonl"
    config["hub"].update(name="<title & value>", audit_log=str(path),
                         status={"password": "test-only"})
    history_id = '12345678"><script>'
    history_agent = "<cutover>"
    history_tool = "<action>"
    secret = "content that belongs only in the approval review"
    digest = "abc123" * 10 + "abcd"
    fields = dict(method="approval", request_id=history_id,
                  agent=history_agent, tool=history_tool, call_sha256=digest)
    write_events(path.with_suffix(".jsonl.1"), [
        dict(fields, decision="pending", ts="2026-01-01T00:00:00.125+0000"),
        dict(method="apns", request_id=history_id, decision="failed",
             ts="2026-01-01T00:00:00.200+00:00"),
    ])
    write_events(path, [
        dict(fields, decision="approved", device="watch",
             ts="2026-01-01T00:00:01.125+00:00"),
        dict(fields, decision="dispatching",
             ts="2026-01-01T00:00:01.142+00:00"),
        dict(fields, decision="succeeded", ms=125, result=secret,
             ts="2026-01-01T00:00:01.267+00:00"),
        dict(method="apns", request_id=history_id, decision="accepted",
             status=200, ts="2026-01-01T00:00:01.500+00:00"),
        dict(method="tools/call", request_id=history_id, decision="deny",
             arguments=secret),
    ])
    now = 100
    tool = "todoist_add-comments"
    queue = ApprovalQueue({tool}, None, None, clock=lambda: now)
    live_id = queue.request(hub.Audit(path), "<agent>", tool,
                            {"content": secret}, review={"body": secret})
    now += 5
    server = hub.build(config, approvals=queue)
    with TestClient(server.http_app()) as client:
        for endpoint in ("/status", "/status/timeline.json"):
            for auth in (None, ("admin", "wrong"), ("unknown", "test-only")):
                response = client.get(endpoint, auth=auth)
                assert response.status_code == 401
                assert response.headers["www-authenticate"] == (
                    'Basic realm="agent-hub"')
        auth = ("admin", "test-only")
        page = client.get("/status", auth=auth)
        data = client.get("/status/timeline.json", auth=auth)
    assert page.status_code == data.status_code == 200
    assert page.headers["cache-control"] == data.headers["cache-control"] == (
        "no-store")
    assert secret not in page.text and secret not in data.text
    assert "<script>" not in page.text
    assert "&lt;title &amp; value&gt;" in page.text
    assert "&lt;cutover&gt;" in page.text and "&lt;action&gt;" in page.text
    assert "&lt;agent&gt;" in page.text
    assert "Pending Approvals" in page.text and "Approval Timeline" in page.text
    assert 'title="12345678&quot;&gt;&lt;script&gt;">12345678</td>' in page.text
    assert f'title="{live_id}">{live_id[:8]}</td>' in page.text
    payload = data.json()
    assert payload["pending"] == [{
        "request_id": live_id, "agent": "<agent>", "tool": tool,
        "age_seconds": 5,
    }]
    live, historical = payload["timeline"]
    assert live["state"] == "pending" and live["request_id"] == live_id
    assert historical == {
        "request_id": history_id, "agent": history_agent, "tool": history_tool,
        "call_sha256": digest[:12],
        "created_ts": "2026-01-01T00:00:00.125+0000",
        "state": "succeeded", "device": "watch", "apns": "accepted (200)",
        "decision_ms": 1000, "dispatch_ms": 125, "total_ms": 1142,
    }


def test_approval_timeline_is_bounded_and_handles_incomplete_requests(tmp_path):
    path = tmp_path / "audit.jsonl"
    stamp = "2026-01-01T00:00:00+0000"
    events = [
        dict(method="approval", ts=stamp, request_id=str(i), decision="pending")
        for i in range(105)
    ]
    incomplete = [
        dict(method="apns", ts=stamp, request_id="apns-only",
             decision="failed"),
        dict(method="approval", ts=stamp, request_id="no-pending",
             decision="unknown", ms=7),
    ]
    write_events(path, events + incomplete)
    with path.open("ab") as stream:
        stream.write(b'{"torn": \xff')
    audit = hub.Audit(path)
    assert audit.read_tail(max_lines=3, max_bytes=250) == incomplete
    timeline = hub.approval_status(audit, None)["timeline"]
    assert len(timeline) == 100
    unknown, apns_only, latest, *_ = timeline
    assert unknown["request_id"] == "no-pending" and unknown["dispatch_ms"] == 7
    assert unknown["state"] == "unknown"
    assert unknown["created_ts"] is None and unknown["total_ms"] is None
    assert apns_only["apns"] == "failed" and apns_only["state"] == "incomplete"
    assert latest["request_id"] == "104"


@pytest.mark.parametrize("last,state,decision_ms,total_ms", [
    ("approved", "approved", 1000, None),
    ("denied", "denied", 1000, 1000),
    ("expired", "expired", None, 1000),
    ("cancelled", "cancelled", None, 1000),
    ("aborted", "aborted", None, 1000),
    ("dispatching", "dispatching", None, None),
])
def test_timeline_latency_depends_on_lifecycle(last, state, decision_ms,
                                              total_ms):
    common = dict(method="approval", request_id="identifier")
    timeline = hub.approval_timeline([
        dict(common, decision="pending", ts="2026-01-01T00:00:00+0000"),
        dict(common, decision=last, device="phone",
             ts="2025-12-31T19:00:01-05:00"),
    ])
    entry, = timeline
    assert entry["state"] == state
    assert entry["decision_ms"] == decision_ms
    assert entry["total_ms"] == total_ms
    assert entry["dispatch_ms"] is None
    assert entry["device"] == ("phone" if decision_ms is not None else None)
