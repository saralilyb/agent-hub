"""Approval admission and expiry with a controlled clock."""

import asyncio
import time
from types import SimpleNamespace

import pytest
from fastmcp.exceptions import ToolError
from test_hub import hub

from approvals import MAX_CALL_BYTES, ApprovalQueue, canonical_json
from mail_approvals import UPDATE_TOOL, MailApprovals, confirmed_regular_folder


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


@pytest.mark.parametrize("catalog,direct", [
    ([{"id": "in", "name": "Inbox"}], False),
    ({"result": [{"id": "in", "name": "Inbox"},
                 {"id": "junk-id", "name": "Filter", "role": "junk"}]}, True),
    ([{"id": "in", "name": "Inbox"},
      {"id": "junk-id", "name": "Filter", "role": "JUNK"}], False),
    ({"folders": [{"id": "in", "name": "Inbox", "role": "junk"}]}, False),
    ([{"id": "in", "name": "Inbox", "path": "Spam"}], False),
    ([{"id": "in", "name": "Inbox", "role": 1}], False),
    ([{"id": "in", "name": "Inbox"}, {}], False),
    ([{"id": "in", "name": "Inbox"}, {"id": "in", "name": "Folder"}], False),
    ([{"id": "different", "name": "Inbox"}], False),
])
def test_non_junk_destination_requires_an_authoritative_match(catalog, direct):
    assert confirmed_regular_folder("in", catalog) is direct


@pytest.mark.parametrize("folder,direct", [
    ("trash", False), ("trash-id", False), ("filter", False),
    ("descendant-id", False), ("Archive/Filter/Keep", False),
    ("lookalike-id", True), ("named-id", False), ("parent-only-id", False),
])
def test_folder_roles_aliases_and_ancestor_paths(folder, direct):
    folders = [
        {"id": "junk-id", "name": "Junk", "role": "junk"},
        {"id": "trash-id", "name": "Filter", "role": "trash",
         "path": "Archive/Filter"},
        {"id": "descendant-id", "name": "Keep", "path": "archive/filter/Keep"},
        {"id": "lookalike-id", "name": "Filtered", "path": "Archive/Filtered"},
        {"id": "named-id", "name": "TrAsH"},
        {"id": "parent-only-id", "name": "Nested", "path": "Spam/Nested"},
    ]
    assert confirmed_regular_folder(folder, folders) is direct


def test_update_folder_absent_null_or_invalid(monkeypatch):
    queue = MailApprovals({"fastmail": object()})

    async def review_messages(ids):
        assert ids == ["1"]
        return [{"id": "1", "subject": "Reviewed"}]

    monkeypatch.setattr(queue, "review_messages", review_messages)
    for args in ({"ids": ["1"], "isRead": True},
                 {"ids": ["1"], "folder": None, "isFlagged": False}):
        assert asyncio.run(queue.prepare(UPDATE_TOOL, args)) == (False, None)
    for folder in ("", "  ", 2):
        required, review = asyncio.run(queue.prepare(
            UPDATE_TOOL, {"ids": ["1"], "folder": folder}))
        assert required and review == {
            "folder": folder, "messages": [{"id": "1", "subject": "Reviewed"}],
        }


@pytest.mark.parametrize("fields", [
    {"keywords": []}, {"mailboxIds": []}, {"addFolder": "Inbox"},
    {"isRead": 1}, {"isRead": "true"}, {"isFlagged": None},
    {"isFlagged": []}, {"folder": "Inbox", "isRead": True, "isFlagged": True},
])
def test_update_requires_approval_outside_strict_allowlist(monkeypatch, fields):
    queue = MailApprovals({"fastmail": object()})

    async def review_messages(ids):
        assert ids == ["1"]
        return [{"id": "1", "subject": "Reviewed"}]

    async def lookup(*args):
        pytest.fail("folder classification must use only allowlisted arguments")

    monkeypatch.setattr(queue, "review_messages", review_messages)
    monkeypatch.setattr(queue, "lookup", lookup)
    required, review = asyncio.run(queue.prepare(
        UPDATE_TOOL, {"ids": ["1"], **fields}))
    assert required and review["messages"][0]["id"] == "1"


@pytest.mark.parametrize("ids", [None, [], "1", ["1", 2], [" "], ["1", "1"],
                                 list(map(str, range(11)))])
def test_update_rejects_invalid_ids_before_lookup(monkeypatch, ids):
    queue = MailApprovals({"fastmail": object()})

    async def unexpected(*args):
        pytest.fail("invalid IDs must be rejected before any lookup")

    monkeypatch.setattr(queue, "lookup", unexpected)
    monkeypatch.setattr(queue, "review_messages", unexpected)
    for fields in ({"isRead": True}, {"folder": "Inbox"}, {"keywords": []}):
        with pytest.raises(ToolError, match="1 to 10 distinct"):
            asyncio.run(queue.prepare(UPDATE_TOOL, {"ids": ids, **fields}))


@pytest.mark.parametrize("extra", [0, 1])
def test_policy_checks_utf8_argument_size_before_classification(tmp_path,
                                                               extra):
    class Queue(ApprovalQueue):
        conditional = {UPDATE_TOOL}

        async def prepare(self, tool, arguments):
            assert not extra
            return False, None

    async def direct(context):
        assert not extra
        return "direct"

    queue = Queue({UPDATE_TOOL}, None, None)
    policy = hub.Policy({"agent": {UPDATE_TOOL}}, set(),
                        hub.Audit(tmp_path / "audit.jsonl"),
                        hub.Health(["fastmail"]), queue)
    policy.agent = lambda: "agent"
    arguments = {"folder": "界" * 20000}
    remaining = MAX_CALL_BYTES - len(canonical_json(arguments))
    arguments["folder"] += "x" * (remaining + extra)
    context = SimpleNamespace(message=SimpleNamespace(name=UPDATE_TOOL,
                                                       arguments=arguments))
    if extra:
        with pytest.raises(ToolError, match="too large"):
            asyncio.run(policy.on_call_tool(context, direct))
    else:
        assert asyncio.run(policy.on_call_tool(context, direct)) == "direct"


@pytest.mark.parametrize("required", [False, True])
def test_policy_rechecks_access_after_classification(tmp_path, required):
    audit = hub.Audit(tmp_path / "audit.jsonl")
    queue = ApprovalQueue({UPDATE_TOOL}, None, None)
    queue.conditional = queue.gated
    health = hub.Health(["fastmail"])
    policy = hub.Policy({"a": {UPDATE_TOOL}}, set(), audit, health, queue)
    policy.agent = lambda: "a"

    async def prepare(tool, arguments):
        policy.update({}, set())
        return required, None

    async def dispatch(context):
        pytest.fail("policy reload revoked the tool")

    queue.prepare = prepare
    context = SimpleNamespace(message=SimpleNamespace(
        name=UPDATE_TOOL, arguments={"ids": ["1"], "folder": "Inbox"},
    ))
    with pytest.raises(ToolError, match=hub.DENIED):
        asyncio.run(policy.on_call_tool(context, dispatch))
    assert not queue.pending
    assert health.state["fastmail"] == {"ok": None, "error": None}
    assert audit.tail(1)[0]["decision"] == "deny"


def test_conditional_cooldown_only_blocks_gated_calls(tmp_path, monkeypatch):
    audit = hub.Audit(tmp_path / "audit.jsonl")
    queue = MailApprovals({"fastmail": object()})
    health = hub.Health(["fastmail"])
    policy = hub.Policy({"a": {UPDATE_TOOL}}, set(), audit, health, queue)
    policy.agent = lambda: "a"
    queue.denied_until["a"] = queue.clock() + 60

    async def prepare(tool, arguments):
        return "folder" in arguments, None

    async def dispatch(context):
        return "direct"

    monkeypatch.setattr(queue, "prepare", prepare)
    args = {"ids": ["1"], "folder": "Junk"}
    context = SimpleNamespace(message=SimpleNamespace(
        name=UPDATE_TOOL, arguments=args,
    ))
    with pytest.raises(ToolError, match="cooldown"):
        asyncio.run(policy.on_call_tool(context, dispatch))
    assert not queue.pending
    assert health.state["fastmail"] == {"ok": None, "error": None}
    del args["folder"]
    assert asyncio.run(policy.on_call_tool(context, dispatch)) == "direct"
    assert health.state["fastmail"]["ok"] is not None
