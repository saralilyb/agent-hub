"""Approval admission and expiry with a controlled clock."""

import asyncio
import time

import pytest
from fastmcp.exceptions import ToolError
from test_hub import hub

from approvals import ApprovalQueue


def test_global_and_agent_pending_caps_and_reuse(tmp_path):
    audit = hub.Audit(tmp_path / "audit.jsonl")
    queue = ApprovalQueue(
        {"trash"}, None, None, max_pending=3, max_pending_per_agent=2,
    )
    first = queue.request(audit, "a", "trash", {"id": 1})
    queue.request(audit, "a", "trash", {"id": 2})
    assert queue.request(audit, "a", "trash", {"id": 1}) == first
    with pytest.raises(ToolError, match="full for this agent"):
        queue.request(audit, "a", "trash", {"id": 3})
    queue.request(audit, "b", "trash", {"id": 3})
    with pytest.raises(ToolError, match="queue full$"):
        queue.request(audit, "c", "trash", {"id": 4})


def test_rolling_hour_counts_new_requests_and_uses_wall_clock(tmp_path):
    audit = hub.Audit(tmp_path / "audit.jsonl")
    assert ApprovalQueue({"trash"}, None, None).clock is time.time
    now = 0
    queue = ApprovalQueue(
        {"trash"}, None, None, clock=lambda: now,
        requests_per_agent_per_hour=2,
    )
    first = queue.request(audit, "a", "trash", {"id": 1})
    assert queue.request(audit, "a", "trash", {"id": 1}) == first
    now = 1
    queue.request(audit, "a", "trash", {"id": 2})
    now = 900
    queue.expire(audit)
    assert first not in queue.pending
    now = 3599
    with pytest.raises(ToolError, match="hourly limit"):
        queue.request(audit, "a", "trash", {"id": 3})
    queue.request(audit, "b", "trash", {"id": 3})
    now = 3600
    queue.request(audit, "a", "trash", {"id": 3})
    with pytest.raises(ToolError, match="hourly limit"):
        queue.request(audit, "a", "trash", {"id": 4})


def test_denial_cooldown_only_applies_to_requesting_agent(tmp_path):
    audit = hub.Audit(tmp_path / "audit.jsonl")
    now = 0
    queue = ApprovalQueue({"trash"}, None, None, clock=lambda: now,
                          deny_cooldown=5)
    args = {"id": 1}
    identifier = queue.request(audit, "a", "trash", args)
    result = asyncio.run(queue.consume_verified(
        audit, lambda *_: True, identifier, queue.pending[identifier].digest,
        "deny", "watch",
    ))
    assert result == "denied"
    now = 4
    with pytest.raises(ToolError, match="cooldown"):
        queue.request(audit, "a", "trash", args)
    queue.request(audit, "b", "trash", args)
    now = 5
    assert queue.request(audit, "a", "trash", args) != identifier
