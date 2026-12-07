"""Approval classification and snapshots with controlled upstream responses."""

import asyncio
from contextlib import asynccontextmanager
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastmcp.exceptions import ToolError
from test_hub import hub  # noqa: F401

import mail_approvals
from approvals import DispatchAborted
from mail_approvals import (
    COMMENT_TOOL,
    DELETE_BLOCK_TOOL,
    SEND_TOOL,
    MailApprovals,
)


def response(payload):
    return SimpleNamespace(is_error=False, structured_content=payload)


@pytest.fixture
def todoist(monkeypatch):
    project = {"id": "project", "isShared": False, "inboxProject": True}

    async def call(tool, arguments):
        if tool == "find-projects":
            return response({"projects": [project]})
        if arguments["type"] == "task":
            return response({"id": "task", "projectId": "project"})
        return response(project)

    client = SimpleNamespace(call_tool=AsyncMock(side_effect=call))

    @asynccontextmanager
    async def session(upstream):
        yield client

    monkeypatch.setattr(mail_approvals, "Client", session)
    return MailApprovals({"todoist": object()}), project, client.call_tool


@pytest.mark.parametrize("notify,required", [
    (None, False), (["me", "none"], False), (["none"], False),
    (["me", "recipient@example.test"], True), (["member"], True),
    (["42"], True), (["ME"], True), ([1], True), ([{"id": "me"}], True),
    ([], True), ("me", True), (False, True),
])
def test_todoist_notification_allowlist(todoist, notify, required):
    queue, _, _ = todoist
    comment = {"projectId": "project", "content": "Example",
               "notifyUsers": notify}
    gated, review = asyncio.run(queue.prepare(COMMENT_TOOL, {
        "comments": [comment],
    }))
    assert gated is required
    if required:
        row, = review["comments"]
        assert row["isShared"] is False
        assert row["notifyUsers"] == notify
        assert row["notificationsRequireApproval"] is True
    else:
        assert review is None


@pytest.mark.parametrize("target", [{"projectId": "project"},
                                    {"taskId": "task"},
                                    {"projectId": "INBOX"}])
@pytest.mark.parametrize("workspace", [{}, {"workspaceId": None},
                                       {"workspaceId": "team"},
                                       {"workspace_id": "team"},
                                       {"workspace_id": 0},
                                       {"workspaceId": ""}])
def test_todoist_privacy_requires_no_workspace(todoist, target, workspace):
    queue, project, _ = todoist
    project.update(workspace)
    required, review = asyncio.run(queue.prepare(COMMENT_TOOL, {
        "comments": [{"content": "Example", **target}],
    }))
    assert required is any(value is not None for value in workspace.values())
    if required:
        row, = review["comments"]
        assert row["isShared"] is not False
        assert all(row[key] == value for key, value in workspace.items())


@pytest.mark.parametrize("count", [0, 1, 25, 26])
def test_todoist_checks_batch_size_before_lookups(todoist, count):
    queue, _, lookup = todoist
    arguments = {"comments": [{"projectId": "project", "content": "Comment"}]
                 * count}
    if 1 <= count <= 25:
        assert asyncio.run(queue.prepare(COMMENT_TOOL, arguments)) == (
            False, None)
        assert lookup.await_count == count
    else:
        with pytest.raises(ToolError, match="1 to 25"):
            asyncio.run(queue.prepare(COMMENT_TOOL, arguments))
        lookup.assert_not_awaited()


@pytest.mark.parametrize("draft", [{}, {"isDraft": False}, {"isDraft": 1}])
def test_send_requires_positive_draft_marker(monkeypatch, draft):
    queue = MailApprovals({"fastmail": object()})
    monkeypatch.setattr(queue, "lookup", AsyncMock(return_value=response({
        "id": "ref", "subject": "Subject", "bodyText": "Original", **draft,
    })))
    for args in ({"draftId": "ref"}, {"emailId": "ref", "mode": "new"},
                 {"draftId": "ref", "mode": "reply"}):
        with pytest.raises(ToolError, match="verify.*reference"):
            asyncio.run(queue.prepare(SEND_TOOL, {"to": ["recipient"], **args}))
    assert asyncio.run(queue.prepare(SEND_TOOL, {
        "emailId": "ref", "mode": "reply", "to": ["recipient"],
    }))[1]["source"]["id"] == "ref"


@pytest.mark.parametrize("args,error", [
    ({"mode": None, "to": ["recipient"]}, "mode"),
    ({"mode": "resend", "emailId": "ref"}, "mode"),
    ({"mode": "reply", "to": ["recipient"]}, "reference"),
    ({"subject": "Subject"}, "recipient"),
    ({"to": []}, "recipient"),
])
def test_send_rejects_invalid_modes_and_missing_recipients(args, error):
    queue = MailApprovals({})
    with pytest.raises(ToolError, match=error):
        asyncio.run(queue.prepare(SEND_TOOL, args))


def test_send_snapshot_excludes_only_volatile_fields(monkeypatch):
    queue = MailApprovals({"fastmail": object()})
    message = {"id": "draft", "isDraft": True, "subject": "Subject",
               "bodyText": "Original", "recipients": ["recipient"],
               "files": [{"name": "example"}], "futureField": {"v": 1},
               "receivedAt": "first", "updatedAt": "first", "size": 1,
               "preview": "first"}
    lookup = AsyncMock(side_effect=lambda *_: response(deepcopy(message)))
    dispatch = AsyncMock()
    monkeypatch.setattr(queue, "lookup", lookup)
    monkeypatch.setattr(queue, "dispatch", dispatch)
    arguments = {"draftId": "draft"}
    required, review = asyncio.run(queue.prepare(SEND_TOOL, arguments))
    assert required
    volatile = {"receivedAt": "second", "updatedAt": "second", "size": 2,
                "preview": "second"}
    assert review["draft"] == {k: v for k, v in message.items()
                               if k not in volatile}
    call = {"tool": SEND_TOOL, "arguments": arguments, "review": review}
    message.update(volatile)
    asyncio.run(queue.dispatch_approved(call))
    dispatch.assert_awaited_once_with(SEND_TOOL, arguments)
    dispatch.reset_mock()
    message["futureField"]["v"] = 2
    with pytest.raises(DispatchAborted):
        asyncio.run(queue.dispatch_approved(call))
    dispatch.assert_not_awaited()


@pytest.mark.parametrize("alteration", [None, "parent-id", "title",
                                        "grandchild", "unavailable"])
def test_logseq_snapshot_binds_graph_and_nested_tree(monkeypatch, alteration):
    queue = MailApprovals({"logseq": object()})
    arguments = {"graph-id": "graph", "block-id": "root"}
    grandchild = {"uuid": "leaf", "kind": "block", "title": "Grandchild"}
    root = {"uuid": "root", "kind": "page", "title": "Root",
            "page-id": "page", "parent-id": "parent", "children": [
                {"uuid": "child", "kind": "block", "title": "Child",
                 "children": [grandchild]},
            ]}
    lookup = AsyncMock(side_effect=lambda *_: response(deepcopy(root)))
    dispatch = AsyncMock()
    monkeypatch.setattr(queue, "lookup", lookup)
    monkeypatch.setattr(queue, "dispatch", dispatch)
    required, review = asyncio.run(queue.prepare(DELETE_BLOCK_TOOL, arguments))
    assert required and review["deletes_entire_page"] is True
    assert review["snapshot"] == root and review["descendant_count"] == 2
    if alteration == "unavailable":
        lookup.side_effect = ToolError("unavailable")
    elif alteration == "grandchild":
        grandchild["title"] = "Updated"
    elif alteration:
        root[alteration] = "Updated"
    call = {"tool": DELETE_BLOCK_TOOL, "arguments": arguments, "review": review}
    if alteration:
        with pytest.raises(DispatchAborted):
            asyncio.run(queue.dispatch_approved(call))
        dispatch.assert_not_awaited()
    else:
        asyncio.run(queue.dispatch_approved(call))
        dispatch.assert_awaited_once_with(DELETE_BLOCK_TOOL, arguments)
    assert lookup.await_count == 2
    lookup.assert_awaited_with("logseq", "getBlock", arguments)


def test_logseq_rejects_an_unexpanded_subtree(monkeypatch):
    queue = MailApprovals({"logseq": object()})
    lookup = AsyncMock(return_value=response({
        "uuid": "root", "kind": "block", "title": "Root", "children": ["leaf"],
    }))
    monkeypatch.setattr(queue, "lookup", lookup)
    with pytest.raises(ToolError, match="verify.*subtree"):
        asyncio.run(queue.prepare(DELETE_BLOCK_TOOL, {"block-id": "root"}))


@pytest.mark.parametrize("kind,flagged", [
    ("block", False), ("page", True), ("Page", True), ("journal", True),
    ("class", True), ("tag", True), ("property", True), ("whiteboard", True),
])
def test_logseq_flags_all_non_block_kinds(monkeypatch, kind, flagged):
    queue = MailApprovals({"logseq": object()})
    monkeypatch.setattr(queue, "lookup", AsyncMock(return_value=response({
        "uuid": "item", "kind": kind, "title": "Entry",
    })))
    required, review = asyncio.run(queue.prepare(
        DELETE_BLOCK_TOOL, {"block-id": "item"},
    ))
    assert required
    assert ("deletes_entire_page" in review) is flagged


def test_fastmail_folder_parent_id_and_items_envelope():
    catalog = {
        "items": [
            {"id": "f-in", "name": "Inbox", "role": "inbox", "parentId": None},
            {"id": "f-jk", "name": "Spam", "role": "junk", "parentId": None},
            {"id": "f-tr", "name": "Trash", "role": "trash", "parentId": None},
            {"id": "f-ok", "name": "Projects", "role": None,
             "parentId": "f-in"},
            {"id": "f-tr-c", "name": "Keep", "role": None, "parentId": "f-tr"},
            {"id": "f-tr-g", "name": "Deep", "role": None,
             "parentId": "f-tr-c"},
            {"id": "f-or", "name": "Orphan", "role": None,
             "parentId": "f-missing"},
        ],
    }
    check = mail_approvals.confirmed_regular_folder
    assert check("Projects", catalog) is True
    assert check("f-ok", catalog) is True
    assert check("Keep", catalog) is False
    assert check("f-tr-c", catalog) is False
    assert check("Deep", catalog) is False
    assert check("Orphan", catalog) is False
