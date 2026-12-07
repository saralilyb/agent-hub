"""Exercise the configured hub and signed device route over local HTTP."""

import asyncio
import base64
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
from contextlib import asynccontextmanager
from hashlib import sha256
from pathlib import Path
from typing import Annotated, Any

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field
from test_e2e import ROOT, _client, _free_port, _sha, _text, _wait_port
from test_pilot_devices import encoded, sign

TOOLS = {
    "fastmail": ("send_email", "update_email", "folder_mode"),
    "todoist": ("add-comments", "inbox_mode"),
    "logseq": ("deleteBlock", "batchDeleteBlockProperty",
               "batchSetBlockProperty", "moveBlocks", "updateBlock"),
}


@pytest.fixture
def stack(tmp_path_factory):
    tmp_path = tmp_path_factory.mktemp("multi-upstream")
    registry = tempfile.TemporaryDirectory(prefix="approval-", dir="/tmp")
    reader, approver = (
        ec.generate_private_key(ec.SECP256R1()) for _ in range(2)
    )
    (Path(registry.name) / "devices.json").write_text(json.dumps({
        "watch": {"read": encoded(reader), "approve": encoded(approver)},
    }))
    hub_port, device_port = _free_port(), _free_port()
    ports = {name: _free_port() for name in TOOLS}
    token = secrets.token_hex(32)
    config = tmp_path / "hub.toml"
    allow = [f"{name}_{tool}" for name, tools in TOOLS.items()
             for tool in (*tools, "writes", "reads")]
    upstreams = "".join(
        f'\n[upstreams.{name}]\nurl = "http://127.0.0.1:{port}/mcp"\n'
        for name, port in ports.items()
    )
    config.write_text(f"""
[hub]
port = {hub_port}
state_dir = "state"
[hub.status]
password = "env:PHASE5_TEST_STATUS_PASSWORD"
[agents.agent]
token_sha256 = "{_sha(token)}"
allow = {json.dumps(allow)}
[approvals]
host = "127.0.0.1"
port = {device_port}
tls = false
device_dir = {json.dumps(registry.name)}
agents = ["agent"]
{upstreams}
""")
    audit = tmp_path / "state" / "audit.jsonl"
    audit.parent.mkdir()
    audit.write_text(json.dumps({
        "method": "apns", "decision": "failed", "request_id": "apns-only",
    }) + "\n")
    env = {**os.environ, "FASTMCP_CHECK_FOR_UPDATES": "off",
           "PHASE5_TEST_STATUS_PASSWORD": "test-only"}
    processes = []
    try:
        for name, port in ports.items():
            processes.append(subprocess.Popen(
                [sys.executable, __file__, name, str(port)], env=env,
            ))
        server = subprocess.Popen(
            [sys.executable, str(ROOT / "hub.py"), "serve", "--config",
             str(config)], env=env,
        )
        processes.append(server)
        for port, process in zip(ports.values(), processes, strict=False):
            _wait_port(port, process)
        _wait_port(hub_port, server)
        _wait_port(device_port, server)
        yield (f"http://127.0.0.1:{hub_port}", token,
               f"http://127.0.0.1:{device_port}", reader, approver)
    finally:
        for process in reversed(processes):
            if process.poll() is None:
                process.terminate()
        for process in reversed(processes):
            process.wait(timeout=10)
        registry.cleanup()


@asynccontextmanager
async def clients(stack):
    hub_url, token, device_url, reader, approver = stack
    async with (
        _client({"url": hub_url + "/mcp"}, token) as agent,
        httpx2.AsyncClient(base_url=device_url) as device,
        httpx2.AsyncClient(base_url=hub_url,
                           auth=("admin", "test-only")) as ops,
    ):
        async def post(operation, *fields):
            stamp, nonce = str(int(time.time())), secrets.token_hex(16)
            data = dict(role="watch", time=stamp, nonce=nonce)
            data.update(zip(("id", "digest"), fields, strict=False))
            data["signature"] = sign(
                reader if operation == "pending" else approver,
                operation, "watch", stamp, nonce, *fields,
            )
            result = await device.post(f"/approvals/{operation}", json=data)
            assert result.status_code == 200
            return result.json()

        async def activity(upstream, kind):
            result = await agent.call_tool(f"{upstream}_{kind}", {})
            return result.structured_content[kind]

        async def rejected_call(tool, arguments, error, *, no_lookup=False):
            upstream, _, _ = tool.partition("_")
            writes = await activity(upstream, "writes")
            reads = await activity(upstream, "reads")
            result = await agent.call_tool(tool, arguments,
                                           raise_on_error=False)
            assert result.is_error and error in _text(result)
            assert (await post("pending"))["pending"] == []
            assert await activity(upstream, "writes") == writes
            if no_lookup:
                assert await activity(upstream, "reads") == reads

        async def checked_call(tool, arguments, *, gated=False,
                               outcome="succeeded", before_approval=None):
            upstream, _, name = tool.partition("_")

            async def writes():
                return await activity(upstream, "writes")

            before = await writes()
            result = await agent.call_tool(tool, arguments,
                                           raise_on_error=False)
            call = None
            if gated:
                assert result.is_error and "Approval pending" in _text(result)
                assert await writes() == before
                item, = (await post("pending"))["pending"]
                assert item["id"] in _text(result)
                raw = base64.b64decode(item["call"])
                call = json.loads(raw)
                assert call["arguments"] == arguments and call["tool"] == tool
                assert raw == json.dumps(
                    call, allow_nan=False, ensure_ascii=False, sort_keys=True,
                    separators=(",", ":"),
                ).encode()
                assert sha256(raw).hexdigest() == item["digest"]
                response = await ops.get("/status/timeline.json")
                assert response.status_code == 200
                pending, = response.json()["pending"]
                assert pending["request_id"] == item["id"]
                assert set(pending) == {"request_id", "agent", "tool",
                                        "age_seconds"}
                if before_approval is not None:
                    await before_approval()
                    before = await writes()
                decision = await post("approve", item["id"], item["digest"])
                assert decision["outcome"] == outcome
                timeline = (await ops.get("/status/timeline.json")).json()
                row = next(entry for entry in timeline["timeline"]
                           if entry["request_id"] == item["id"])
                assert row["state"] == outcome
            else:
                assert not result.is_error
                assert (await post("pending"))["pending"] == []
            expected = [{"tool": name, "arguments": arguments}]
            assert await writes() == before + (
                expected if outcome == "succeeded" else [])
            return call

        page = await ops.get("/status")
        assert "fastmail_send_email (a)" in page.text
        assert "todoist_add-comments (a*)" in page.text
        yield agent, checked_call, rejected_call, ops


def test_fastmail_update_approval_paths(stack):
    async def run():
        async with clients(stack) as (agent, call, reject, _):
            tool = "fastmail_update_email"
            await call(tool, {"ids": ["M1"], "isRead": True})
            await call(tool, {"ids": ["M1"], "isFlagged": False})
            await call(tool, {"ids": ["M1"], "folder": "Inbox"})
            await call(tool, {"ids": [str(i) for i in range(10)],
                              "folder": "Inbox"})
            for folder in ("JuNk", "Spam", "filter", "M-junk", "System/Filter",
                           "M-spam", "not-listed", "TrAsH", "M-trash",
                           "System/Bin", "M-junk-child", "M-trash-child",
                           "sPAM/Keep", "M-trash-name"):
                approved = await call(tool, {"ids": ["M1"], "folder": folder},
                                      gated=True)
                assert approved["review"] == {
                    "folder": folder,
                    "messages": [{"id": "M1", "subject": "Review subject"}],
                }
            for fields in ({"keywords": ["x"]}, {"mailboxIds": ["M1"]},
                           {"addFolder": "Inbox"}, {"isRead": "true"},
                           {"isFlagged": 1},
                           {"folder": "Inbox", "isRead": True,
                            "isFlagged": False}):
                await call(tool, {"ids": ["M1"], **fields}, gated=True)
            for mode in ("error", "unexpected", "no-roles"):
                await agent.call_tool("fastmail_folder_mode", {"mode": mode})
                await call(tool, {"ids": ["M1"], "folder": "Inbox"}, gated=True)
            await reject(tool, {"ids": ["missing"], "folder": "Junk"},
                         "Could not verify")
    asyncio.run(run())


def test_fastmail_send_approval_binds_arguments_and_draft(stack):
    async def run():
        async with clients(stack) as (_, call, reject, _):
            tool = "fastmail_send_email"
            args = {
                "to": ["recipient"], "cc": ["copy"], "bcc": ["blind copy"],
                "sender": "sender", "subject": "Subject", "body": "Full 本文\n",
                "attachments": [{"blobId": "a", "name": "attachment"}],
            }
            approved = await call(tool, args, gated=True)
            assert approved == {
                "agent": "agent", "tool": tool, "arguments": args,
            }
            for key in ("draftId", "emailId"):
                approved = await call(tool, {key: "draft"}, gated=True)
                assert approved["review"]["draft"] == {
                    "id": "draft", "subject": "Review subject", "isDraft": True,
                    "bodyText": "Original", "from": ["sender"], "files": ["f1"],
                    "recipients": ["recipient"], "bcc": ["blind copy"],
                    "attachments": [{"id": "A1"}], "futureField": {"v": 1},
                }
            for key in ("bodyText", "files", "recipients", "attachments"):
                await call(tool, {"draftId": f"draft-drift-{key}"}, gated=True,
                           outcome="aborted")
            for mode in ("reply", "forward"):
                approved = await call(tool, {
                    "emailId": "original", "mode": mode, "to": ["recipient"],
                }, gated=True)
                assert approved["review"]["source"]["isDraft"] is False
            for ref in ("missing", "draft-missing-marker", "original"):
                await reject(tool, {"draftId": ref}, "Could not verify")
            await reject(tool, {"draftId": "draft-empty"}, "recipient")
            await reject(tool, {"subject": "No recipient"}, "recipient",
                         no_lookup=True)
            await reject(tool, {"draftId": "draft", "mode": "resend"}, "mode",
                         no_lookup=True)
    asyncio.run(run())


def test_todoist_comment_approval_paths(stack):
    async def run():
        async with clients(stack) as (agent, call, _, _):
            tool = "todoist_add-comments"
            private = {"projectId": "private", "content": "private comment"}
            shared = {"projectId": "shared", "content": "Full shared\ncomment",
                      "notifyUsers": ["a", "b"]}
            await call(tool, {"comments": [private]})
            await call(tool, {"comments": [
                {"taskId": "private-task", "content": "via task"},
                {"projectId": "INBOX", "content": "alias",
                 "notifyUsers": ["me", "none"]},
                {**private, "notifyUsers": None},
            ]})
            cases = [
                ([shared], [True]),
                ([{"taskId": "shared-task", "content": "via task"}], [True]),
                ([private, shared], [False, True]),
                ([{"projectId": "missing", "content": "lookup fails"}],
                 ["unknown"]),
                ([{"projectId": "no-field", "content": "field missing"}],
                 ["unknown"]),
                ([{"projectId": "wrong-type", "content": "field is a string"}],
                 ["unknown"]),
                ([{"projectId": "workspace", "content": "Workspace project"}],
                 ["unknown"]),
                ([{"taskId": "snake-task", "content": "Workspace via task"}],
                 ["unknown"]),
                ([{"projectId": "private", "taskId": "shared-task",
                   "content": "both targets"}], ["unknown"]),
            ]
            for comments, sharing in cases:
                approved = await call(tool, {"comments": comments}, gated=True)
                reviews = approved["review"]["comments"]
                assert [r["content"] for r in reviews] == [
                    c["content"] for c in comments
                ]
                assert [r["notifyUsers"] for r in reviews] == [
                    c.get("notifyUsers") for c in comments
                ]
                assert [r["isShared"] for r in reviews] == sharing
                if True in sharing:
                    row = reviews[sharing.index(True)]
                    assert row["projectId"] == "shared"
                    assert row["projectName"] == "Shared project"
            for notify in (["me", "recipient@example.test"], ["42"], ["Member"],
                           [4], "me", []):
                approved = await call(tool, {"comments": [
                    {**private, "notifyUsers": notify},
                ]}, gated=True)
                row, = approved["review"]["comments"]
                assert row["isShared"] is False
                assert row["notificationsRequireApproval"] is True
                assert row["notifyUsers"] == notify
            for workspace_key in ("workspaceId", "workspace_id"):
                await agent.call_tool("todoist_inbox_mode",
                                      {"mode": workspace_key})
                approved = await call(tool, {"comments": [
                    {"projectId": "INBOX", "content": "Workspace Inbox"},
                ]}, gated=True)
                row, = approved["review"]["comments"]
                assert row["isShared"] is not False
                assert row[workspace_key] == "team"
    asyncio.run(run())


def test_logseq_approval_paths(stack):
    async def run():
        async with clients(stack) as (agent, call, reject, _):
            tool = "logseq_deleteBlock"
            args = {"block-id": "block", "graph-id": "graph"}
            approved = await call(tool, args, gated=True)
            review = approved["review"]
            assert review["kind"] == "block" and review["title"] == "Preview"
            assert review["page-id"] == "page"
            assert review["parent-id"] == "parent"
            assert review["descendant_count"] == 2
            child, = review["snapshot"]["children"]
            assert child["children"][0]["title"] == "Nested leaf"
            page = await call(tool, {"block-id": "page"}, gated=True)
            assert page["review"]["kind"] == "page"
            assert page["review"]["deletes_entire_page"] is True
            await reject(tool, {"block-id": "no-preview"}, "Could not verify")

            async def move():
                await agent.call_tool("logseq_moveBlocks",
                                      {"blocks": ["moved"]})

            async def edit():
                await agent.call_tool("logseq_updateBlock", {
                    "block-id": "nested", "title": "Changed",
                })

            async def lose_reference():
                await agent.call_tool("logseq_moveBlocks", {"blocks": ["lost"]})

            for block, mutation in (("moved", move), ("nested", edit),
                                    ("lost", lose_reference)):
                await call(tool, {"block-id": block}, gated=True,
                           outcome="aborted", before_approval=mutation)
            for tool in ("batchDeleteBlockProperty", "batchSetBlockProperty"):
                await call(f"logseq_{tool}", {"entries": [
                    {"block-id": "block", "property": "label", "value": "test"},
                ]}, gated=True)
                result = await agent.call_tool(
                    f"logseq_{tool}", {"entries": []}, raise_on_error=False,
                )
                assert result.is_error and "non-empty" in _text(result)
            await call("logseq_moveBlocks", {"blocks": ["block"]})
    asyncio.run(run())


def test_conditional_limits_precede_upstream_reads(stack):
    async def run():
        async with clients(stack) as (_, call, reject, _):
            update = "fastmail_update_email"
            comments = "todoist_add-comments"
            private = {"projectId": "private", "content": "Example"}
            await reject(update, {"ids": ["M1"], "folder": "界" * 22000},
                         "too large", no_lookup=True)
            await reject(comments, {"comments": [{**private, "content": "界"
                                                 * 22000}]},
                         "too large", no_lookup=True)
            for fields in ({"folder": "Inbox"}, {"isRead": True},
                           {"folder": "M-junk"}, {"keywords": []}):
                await reject(update, {"ids": [str(i) for i in range(11)],
                                      **fields}, "1 to 10", no_lookup=True)
            await reject(update, {"ids": [], "folder": "Inbox"},
                         "1 to 10", no_lookup=True)
            for count in (0, 26):
                await reject(comments, {"comments": [private] * count},
                             "1 to 25", no_lookup=True)
            await call(comments, {"comments": [private] * 25})
    asyncio.run(run())


def test_timeline_reports_apns_only_as_incomplete(stack):
    async def run():
        async with clients(stack) as (_, _, _, ops):
            response = await ops.get("/status/timeline.json")
            assert response.status_code == 200
            row, = response.json()["timeline"]
            assert row["request_id"] == "apns-only"
            assert row["state"] == "incomplete" and row["apns"] == "failed"
    asyncio.run(run())


def test_check_rejects_renamed_approval_upstream(tmp_path):
    config = tmp_path / "hub.toml"
    source = """
[upstreams.renamed]
url = "http://127.0.0.1:1/mcp"
[approvals]
host = "127.0.0.1"
port = 19899
device_dir = "devices"
"""
    command = [sys.executable, str(ROOT / "hub.py"), "check", "--config",
               str(config)]
    config.write_text(source)
    result = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert result.returncode == 1
    assert "[approvals] needs a gated upstream" in result.stderr
    config.write_text(source.replace("upstreams.renamed", "upstreams.fastmail"))
    result = subprocess.run(command, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0 and "1 upstreams" in result.stdout


def fastmail_tools(server, record, observe):
    mode = "normal"
    seen = set()
    folders = [
        {"id": "M-inbox", "name": "Inbox", "path": "Inbox", "role": "inbox"},
        {"id": "M-junk", "name": "Filter", "path": "System/Filter",
         "role": "junk"},
        {"id": "M-spam", "name": "Spam", "role": None},
        {"id": "M-trash", "name": "Bin", "path": "System/Bin", "role": "trash"},
        {"id": "M-trash-name", "name": "Trash"},
        {"id": "M-spam-child", "name": "Kept spam", "path": "Spam/Keep"},
        {"id": "M-junk-child", "name": "Kept junk",
         "path": "system/filter/Keep"},
        {"id": "M-trash-child", "name": "Kept trash",
         "path": "system/bin/Keep"},
    ]

    @server.tool
    def folder_mode(mode_name: Annotated[str, Field(alias="mode")]) -> dict:
        nonlocal mode
        mode = mode_name
        return {}

    @server.tool
    def list_folders() -> dict:
        observe("list_folders")
        if mode == "error":
            raise ToolError("unavailable")
        if mode == "no-roles":
            return {"folders": [{"id": "M-inbox", "name": "Inbox"}]}
        return {"folders": folders if mode == "normal" else {"unexpected": 1}}

    @server.tool
    def read_email(id: str, includeQuotedText: bool = False) -> dict:
        observe("read_email")
        if id == "missing":
            raise ToolError("missing")
        data = {"id": id, "subject": "Review subject"}
        if id.startswith("draft") or id == "original":
            assert includeQuotedText
            data.update({
                "isDraft": id != "original", "bodyText": "Original",
                "from": ["sender"], "recipients": ["recipient"],
                "bcc": ["blind copy"], "files": ["f1"],
                "attachments": [{"id": "A1"}], "futureField": {"v": 1},
                "receivedAt": "later" if id in seen else "earlier",
                "updatedAt": "later" if id in seen else "earlier",
                "preview": "changed" if id in seen else "original", "size": 40,
            })
            if id == "draft-missing-marker":
                del data["isDraft"]
            if id == "draft-empty":
                del data["recipients"], data["bcc"]
            if id.startswith("draft-drift-") and id in seen:
                key = id.removeprefix("draft-drift-")
                data[key] = "Changed" if key == "bodyText" else ["Changed"]
            seen.add(id)
        return data

    @server.tool
    def update_email(ids: list[str], folder: str | None = None,
                     isRead: Any = None, isFlagged: Any = None,
                     keywords: list[str] | None = None,
                     mailboxIds: list[str] | None = None,
                     addFolder: str | None = None) -> dict:
        arguments = dict(ids=ids, folder=folder, isRead=isRead,
                         isFlagged=isFlagged, keywords=keywords,
                         mailboxIds=mailboxIds, addFolder=addFolder)
        return record("update_email", {key: value
                                       for key, value in arguments.items()
                                       if value is not None})

    @server.tool
    def send_email(sender: str | None = None, to: list[str] | None = None,
                   cc: list[str] | None = None, bcc: list[str] | None = None,
                   subject: str | None = None, body: str | None = None,
                   attachments: list[dict] | None = None,
                   draftId: str | None = None,
                   emailId: str | None = None, mode: str | None = None) -> dict:
        arguments = dict(sender=sender, to=to, cc=cc, bcc=bcc, subject=subject,
                         body=body, attachments=attachments, draftId=draftId,
                         emailId=emailId, mode=mode)
        return record("send_email", {
            key: value for key, value in arguments.items() if value is not None
        })


def todoist_tools(server, record, observe):
    inbox_workspace = None

    @server.tool
    def inbox_mode(mode: str) -> dict:
        nonlocal inbox_workspace
        inbox_workspace = mode
        return {}

    @server.tool(name="fetch-object")
    def fetch_object(type: str, id: str) -> dict:
        observe("fetch-object")
        if id == "missing":
            raise ToolError("missing")
        if type == "task":
            data = {"id": id, "projectId": id.removesuffix("-task")}
        else:
            data = {"id": id, "name": f"{id.capitalize()} project"}
            if id != "no-field":
                data["isShared"] = "false" if id == "wrong-type" else (
                    id == "shared")
            if id == "workspace":
                data["workspaceId"] = "team"
            if id == "snake":
                data["workspace_id"] = "team"
        return {"type": type, "id": id, "object": data}

    @server.tool(name="find-projects")
    def find_projects(cursor: str | None = None) -> dict:
        observe("find-projects")
        if cursor is None:
            return {"projects": [], "nextCursor": "second-page"}
        inbox = {"id": "default", "name": "受信箱", "inboxProject": True,
                 "isShared": False, "workspaceId": None}
        if inbox_workspace:
            inbox[inbox_workspace] = "team"
        return {"projects": [inbox]}

    @server.tool(name="add-comments")
    def add_comments(comments: list[dict]) -> dict:
        return record("add-comments", {"comments": comments})


def logseq_tools(server, record, observe):
    block = Annotated[str, Field(alias="block-id")]
    graph = Annotated[str | None, Field(alias="graph-id")]
    moved = set()
    edited = {}

    @server.tool(name="getBlock")
    def get_block(block_id: block, graph_id: graph = None) -> dict:
        observe("getBlock")
        if block_id == "no-preview" or (block_id == "lost" and "lost" in moved):
            raise ToolError("unavailable")
        if block_id == "block":
            assert graph_id == "graph"
        leaf = {"uuid": "leaf", "kind": "block",
                "title": edited.get(block_id, "Nested leaf")}
        child = {"uuid": "child", "kind": "block", "title": "Child",
                 "children": [leaf]}
        return {
            "uuid": block_id, "kind": "page" if block_id == "page" else "block",
            "title": "Preview", "page-id": "page", "children": [child],
            "parent-id": "moved" if block_id in moved else "parent",
        }

    @server.tool(name="deleteBlock")
    def delete_block(block_id: block, graph_id: graph = None) -> dict:
        args = {"block-id": block_id}
        if graph_id is not None:
            args["graph-id"] = graph_id
        return record("deleteBlock", args)

    @server.tool(name="batchDeleteBlockProperty")
    def batch_delete(entries: list[dict]) -> dict:
        return record("batchDeleteBlockProperty", {"entries": entries})

    @server.tool(name="batchSetBlockProperty")
    def batch_set(entries: list[dict]) -> dict:
        return record("batchSetBlockProperty", {"entries": entries})

    @server.tool(name="moveBlocks")
    def move_blocks(blocks: list[str]) -> dict:
        moved.update(blocks)
        return record("moveBlocks", {"blocks": blocks})

    @server.tool(name="updateBlock")
    def update_block(block_id: block, title: str) -> dict:
        edited[block_id] = title
        return record("updateBlock", {"block-id": block_id, "title": title})


if __name__ == "__main__":
    upstream, port = sys.argv[1:]
    server = FastMCP(upstream)
    received = []
    lookups = []

    @server.tool
    def writes() -> dict:
        return {"writes": received}

    @server.tool
    def reads() -> dict:
        return {"reads": lookups}

    def record(tool, arguments):
        received.append({"tool": tool, "arguments": arguments})
        return {"ok": True}

    {"fastmail": fastmail_tools, "todoist": todoist_tools,
     "logseq": logseq_tools}[upstream](server, record, lookups.append)
    server.run(transport="http", host="127.0.0.1", port=int(port),
               show_banner=False)
