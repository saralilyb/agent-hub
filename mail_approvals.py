"""Upstream tool approval using the enrolled phone and Watch."""

import asyncio
import json
from contextlib import nullcontext, suppress
from pathlib import Path

import uvicorn
from fastmcp import Client
from fastmcp.exceptions import ToolError
from mcp.types import TextContent

from apns import DEFAULT_KEY_READER, PilotPush
from approvals import ApprovalQueue, DispatchAborted, canonical_json
from pilot_devices import (
    DeviceHostGuard,
    DeviceRegistry,
    device_app,
    device_control,
    registry_lock,
)

TRASH_TOOL = "fastmail_delete_email"
SEND_TOOL = "fastmail_send_email"
UPDATE_TOOL = "fastmail_update_email"
COMMENT_TOOL = "todoist_add-comments"
DELETE_BLOCK_TOOL = "logseq_deleteBlock"
ALWAYS_GATED = frozenset({
    TRASH_TOOL, SEND_TOOL, DELETE_BLOCK_TOOL,
    "logseq_batchDeleteBlockProperty", "logseq_batchSetBlockProperty",
})
CONDITIONALLY_GATED = frozenset({UPDATE_TOOL, COMMENT_TOOL})
SPECIAL_FOLDERS = {"junk", "spam", "trash"}
UPDATE_FIELDS = {"ids", "folder", "isRead", "isFlagged"}
SEND_RECIPIENT_FIELDS = {"to", "cc", "bcc", "recipients"}
DRAFT_BODY_FIELDS = ("bodyText", "body", "textBody", "bodyHtml", "htmlBody")
VOLATILE_MESSAGE_FIELDS = {"receivedAt", "updatedAt", "size", "preview"}


def gated_tools(upstreams):
    return {
        tool for tool in ALWAYS_GATED | CONDITIONALLY_GATED
        if tool.partition("_")[0] in upstreams
    }


def result_value(result):
    if not result.is_error:
        if result.structured_content is not None:
            return result.structured_content
        if (len(result.content) == 1
                and isinstance(result.content[0], TextContent)):
            return json.loads(result.content[0].text)
    raise ValueError("Unexpected upstream response")


def result_object(result):
    value = result_value(result)
    if not isinstance(value, dict):
        raise ValueError("Expected an upstream object")
    return value


def nonempty_string(value):
    return isinstance(value, str) and bool(value.strip())


def confirmed_regular_folder(folder, reply):
    if isinstance(reply, dict):
        for key in ("items", "folders", "result"):
            if key in reply:
                reply = reply[key]
                break
    if not isinstance(reply, list):
        return False
    destination = folder.strip().casefold()
    if SPECIAL_FOLDERS.intersection(destination.split("/")):
        return False
    matches = []
    restricted_paths = []
    restricted_ids = set()
    parents = {}
    has_junk_role = False
    for item in reply:
        if not isinstance(item, dict) or not all(
                nonempty_string(item.get(key)) for key in ("id", "name")):
            return False
        aliases = [item.get(key) for key in ("id", "name", "path", "role")]
        parent = item.get("parentId")
        if any(value is not None and not nonempty_string(value)
               for value in (*aliases, parent)):
            return False
        identifier, name, path, role = (
            value.strip().casefold() if value is not None else ""
            for value in aliases
        )
        parent_id = parent.strip().casefold() if parent is not None else None
        if identifier in parents:
            return False
        parents[identifier] = parent_id
        has_junk_role = has_junk_role or item.get("role") == "junk"
        aliases = {identifier, name, path, role}
        restricted = bool(SPECIAL_FOLDERS & aliases or
                          SPECIAL_FOLDERS.intersection(path.split("/")))
        if restricted:
            restricted_ids.add(identifier)
            if path:
                restricted_paths.append(path.rstrip("/") + "/")
        if destination in aliases:
            if restricted:
                return False
            matches.append((identifier, path))
    if not (has_junk_role and len(matches) == 1):
        return False
    matched_id, matched_path = matches[0]
    if any(matched_path.startswith(path) for path in restricted_paths):
        return False
    seen = {matched_id}
    parent_id = parents[matched_id]
    while parent_id is not None:
        if (parent_id in restricted_ids or parent_id not in parents
                or parent_id in seen):
            return False
        seen.add(parent_id)
        parent_id = parents[parent_id]
    return True


def message_ids(arguments):
    ids = arguments.get("ids")
    if (not isinstance(ids, list) or not 1 <= len(ids) <= 10
            or not all(nonempty_string(i) and len(i) <= 256 for i in ids)
            or len(set(ids)) != len(ids)):
        raise ToolError("Provide 1 to 10 distinct Fastmail message IDs.")
    return ids


def has_recipient(fields):
    return any(nonempty_string(value) or (isinstance(value, (list, dict))
                                         and bool(value))
               for key in SEND_RECIPIENT_FIELDS
               if (value := fields.get(key)) is not None)


def descendant_count(block):
    children = block.get("children", [])
    if not isinstance(children, list) or not all(
            isinstance(child, dict) for child in children):
        raise ValueError("Unexpected Logseq children")
    return sum(1 + descendant_count(child) for child in children)


class MailApprovals(ApprovalQueue):
    def __init__(self, upstream):
        self.upstreams = (upstream if isinstance(upstream, dict)
                          else {"fastmail": upstream})
        super().__init__(gated_tools(self.upstreams), None, self.execute)
        self.conditional = self.gated & CONDITIONALLY_GATED

    async def lookup(self, upstream, tool, arguments, *, ensure_allowed=None):
        async with Client(self.upstreams[upstream]) as client:
            if ensure_allowed is not None:
                ensure_allowed()
            return await client.call_tool(tool, arguments)

    async def review(self, arguments):
        if set(arguments) != {"ids"}:
            raise ToolError("Provide 1 to 10 distinct Fastmail message IDs.")
        return await self.review_messages(message_ids(arguments))

    async def review_messages(self, ids):
        items = []
        try:
            async with Client(self.upstreams["fastmail"]) as client:
                for identifier in ids:
                    result = await client.call_tool(
                        "read_email", {"id": identifier})
                    message = result_object(result)
                    if message.get("id") != identifier:
                        raise ValueError("Unexpected Fastmail message ID")
                    subject = message.get("subject", "")
                    if not isinstance(subject, str):
                        raise ValueError("Unexpected Fastmail subject")
                    items.append({"id": identifier, "subject": subject[:256]})
        except Exception:
            raise ToolError("Could not verify Fastmail messages.") from None
        return items

    async def prepare(self, tool, arguments):
        if tool == TRASH_TOOL:
            return True, await self.review(arguments)
        if tool == SEND_TOOL:
            return True, await self.review_send(arguments)
        if tool == UPDATE_TOOL:
            return await self.prepare_update(arguments)
        if tool == COMMENT_TOOL:
            return await self.prepare_comments(arguments)
        if tool == DELETE_BLOCK_TOOL:
            return True, await self.review_block(arguments)
        entries = arguments.get("entries")
        if (not isinstance(entries, list) or not entries
                or not all(isinstance(entry, dict) and entry
                           for entry in entries)):
            raise ToolError("Provide a non-empty list of Logseq entries.")
        return True, None

    async def prepare_update(self, arguments):
        ids = message_ids(arguments)
        folder = arguments.get("folder")
        if arguments.keys() < UPDATE_FIELDS and all(
            type(arguments[key]) is bool
            for key in arguments.keys() & {"isRead", "isFlagged"}
        ):
            if folder is None:
                return False, None
            if nonempty_string(folder):
                try:
                    result = await self.lookup("fastmail", "list_folders", {})
                    if confirmed_regular_folder(folder, result_value(result)):
                        return False, None
                except Exception:
                    pass  # An unverifiable destination requires approval.
        messages = await self.review_messages(ids)
        return True, {"folder": folder, "messages": messages}

    async def review_send(self, arguments):
        mode = arguments.get("mode", "new")
        if mode not in ("new", "reply", "forward"):
            raise ToolError(
                "Fastmail send mode must be new, reply, or forward."
            )
        references = {
            key: arguments[key] for key in ("draftId", "emailId")
            if key in arguments
        }
        if not references:
            if mode != "new":
                raise ToolError("Provide a Fastmail send reference.")
            if not has_recipient(arguments):
                raise ToolError("Provide a Fastmail recipient.")
            return None
        source = "draftId" not in references and mode in ("reply", "forward")
        try:
            if not all(nonempty_string(value) for value in references.values()):
                raise ValueError("Invalid Fastmail message reference")
            identifier, = set(references.values())
            result = await self.lookup("fastmail", "read_email", {
                "id": identifier, "includeQuotedText": True,
            })
            message = result_object(result)
            bodies = [message[key] for key in DRAFT_BODY_FIELDS
                      if isinstance(message.get(key), str)]
            if (message.get("id") != identifier or not bodies
                    or not isinstance(message.get("subject"), str)
                    or any("[Message truncated" in body for body in bodies)
                    or (not source and message.get("isDraft") is not True)):
                raise ValueError("Incomplete Fastmail message")
        except Exception:
            raise ToolError(
                "Could not verify the Fastmail send reference."
            ) from None
        kind = "source" if source else "draft"
        recipients = arguments if source else message | arguments
        if not has_recipient(recipients):
            raise ToolError("Provide a Fastmail recipient.")
        snapshot = {key: value for key, value in message.items()
                    if key not in VOLATILE_MESSAGE_FIELDS}
        return {kind: snapshot}

    async def review_block(self, arguments):
        identifier = arguments.get("block-id")
        if not nonempty_string(identifier):
            raise ToolError("Provide a Logseq block ID.")
        try:
            # Preview the same graph when the write explicitly selects it.
            lookup = {key: arguments[key] for key in ("graph-id", "block-id")
                      if key in arguments}
            result = await self.lookup("logseq", "getBlock", lookup)
            value = result_object(result)
            block = value.get("block", value)
            if (not isinstance(block, dict)
                    or block.get("uuid", identifier) != identifier
                    or not nonempty_string(block.get("kind"))
                    or not isinstance(block.get("title"), str)):
                raise ValueError("Unexpected Logseq block")
            review = {key: block.get(key)
                      for key in ("kind", "title", "page-id", "parent-id")}
            review.update({"block-id": identifier,
                           "descendant_count": descendant_count(block),
                           "snapshot": block})
            if block["kind"] != "block":
                review["deletes_entire_page"] = True
        except Exception:
            raise ToolError(
                "Could not verify the Logseq block and subtree."
            ) from None
        return review

    async def prepare_comments(self, arguments):
        comments = arguments.get("comments")
        if not isinstance(comments, list) or not 1 <= len(comments) <= 25:
            raise ToolError("Provide 1 to 25 Todoist comments.")
        reviews = []
        for comment in comments:
            if not isinstance(comment, dict):
                reviews.append({"content": comment, "isShared": "unknown"})
                continue
            notify = comment.get("notifyUsers")
            review = {"content": comment.get("content"), "notifyUsers": notify,
                      "isShared": "unknown"}
            if notify is not None and not (
                isinstance(notify, list) and notify
                and all(type(user) is str and user in ("me", "none")
                        for user in notify)
            ):
                review["notificationsRequireApproval"] = True
            review.update({key: comment[key] for key in ("projectId", "taskId")
                           if key in comment})
            reviews.append(review)
        try:
            async with Client(self.upstreams["todoist"]) as client:
                for comment, review in zip(comments, reviews, strict=True):
                    await self.review_comment(client, comment, review)
        except Exception:
            return True, {"comments": reviews}
        required = (set(arguments) != {"comments"}
                    or any(r["isShared"] is not False
                           or r.get("notificationsRequireApproval")
                           for r in reviews))
        return required, {"comments": reviews} if required else None

    @staticmethod
    async def todoist_object(client, kind, identifier):
        result = await client.call_tool("fetch-object", {
            "type": kind, "id": identifier,
        })
        value = result_object(result)
        obj = value.get("object", value)
        if (value.get("id", identifier) != identifier
                or value.get("type", kind) != kind
                or not isinstance(obj, dict) or obj.get("id") != identifier):
            raise ValueError("Unexpected Todoist object")
        return obj

    @staticmethod
    async def inbox_project(client):
        arguments = {}
        seen = set()
        while True:
            result = await client.call_tool("find-projects", arguments)
            value = result_object(result)
            projects = value["projects"]
            if (not isinstance(projects, list)
                    or not all(isinstance(p, dict) for p in projects)):
                raise ValueError("Unexpected Todoist projects")
            inboxes = [p for p in projects if p.get("inboxProject") is True]
            if inboxes:
                inbox, = inboxes
                if nonempty_string(inbox.get("id")):
                    return inbox
                raise ValueError("Unexpected Todoist Inbox ID")
            cursor = value.get("nextCursor")
            if not nonempty_string(cursor) or cursor in seen:
                raise ValueError("Todoist Inbox unavailable")
            seen.add(cursor)
            arguments = {"cursor": cursor}

    async def review_comment(self, client, comment, review):
        if not isinstance(comment, dict):
            return
        targets = comment.keys() & {"projectId", "taskId"}
        if (len(targets) != 1 or not nonempty_string(comment.get("content"))
                or comment.keys() - {"projectId", "taskId", "content",
                                     "notifyUsers"}):
            return
        target, = targets
        identifier = comment[target]
        if not nonempty_string(identifier):
            return
        try:
            if target == "taskId":
                task = await self.todoist_object(client, "task", identifier)
                identifier = task.get("projectId")
                if task.get("isDeleted") or not nonempty_string(identifier):
                    return
                review["projectId"] = identifier
            if identifier.casefold() == "inbox":
                project = await self.inbox_project(client)
                review["resolvedProjectId"] = project["id"]
            else:
                project = await self.todoist_object(
                    client, "project", identifier)
            if isinstance(project.get("name"), str):
                review["projectName"] = project["name"]
            workspace = {key: project[key]
                         for key in ("workspaceId", "workspace_id")
                         if project.get(key) is not None}
            review.update(workspace)
            shared = project.get("isShared")
            if shared is True or (shared is False and not workspace):
                review["isShared"] = shared
        except Exception:
            pass  # "unknown" remains visible in the review.

    async def dispatch_approved(self, call, *, ensure_allowed=None):
        tool = call["tool"]
        if tool in (SEND_TOOL, DELETE_BLOCK_TOOL):
            review = (self.review_send if tool == SEND_TOOL
                      else self.review_block)
            try:
                current = await review(call["arguments"])
                unchanged = (canonical_json(current)
                             == canonical_json(call.get("review")))
            except Exception:
                raise DispatchAborted(
                    "Could not recheck approval review"
                ) from None
            if not unchanged:
                raise DispatchAborted("Approval review changed")
        if ensure_allowed is None:
            await super().dispatch_approved(call)
        else:
            ensure_allowed()
            await self.dispatch(tool, call["arguments"],
                                ensure_allowed=ensure_allowed)

    async def execute(self, tool, arguments, *, ensure_allowed=None):
        if tool not in self.gated:
            raise ValueError("Unexpected approved tool")
        upstream, _, name = tool.partition("_")
        result = await self.lookup(upstream, name, arguments,
                                   ensure_allowed=ensure_allowed)
        if result.is_error:
            raise ValueError("Approved tool returned an error")
        if tool == TRASH_TOOL:
            receipt = result_object(result)
            trashed = receipt.get("trashed")
            if (not isinstance(trashed, list)
                    or sorted(trashed) != sorted(arguments["ids"])
                    or receipt.get("notTrashed")):
                raise ValueError("Fastmail did not confirm every move to Trash")
        if tool == COMMENT_TOOL:
            receipt = result.structured_content
            if isinstance(receipt, dict) and (
                    receipt.get("failureCount") or receipt.get("failures")):
                raise ValueError("Todoist did not post every comment")


async def serve(hub, hub_options, settings, policy):
    directory = Path(settings["device_dir"])
    with registry_lock(directory):
        registry = DeviceRegistry(directory)
        async with device_control(registry, policy):
            await serve_with_registry(hub, hub_options, settings, policy,
                                      registry)


async def serve_with_registry(hub, hub_options, settings, policy, registry):
    directory = registry.directory
    queue = policy.approvals
    push = PilotPush(directory, registry, policy.audit, queue,
                     key_reader=settings.get("key_reader", DEFAULT_KEY_READER))
    queue.on_pending = push.notify
    app = device_app(registry, queue, policy)
    app.add_middleware(DeviceHostGuard, host=settings["host"],
                       external_url=settings.get("external_url"),
                       audit=policy.audit)
    ssl_options = {}
    if settings.get("tls", True):
        ssl_options = {"ssl_certfile": directory / "cert.pem",
                       "ssl_keyfile": directory / "tls.key"}
    config = uvicorn.Config(
        app, host=settings["host"], port=settings["port"],
        access_log=False, **ssl_options,
    )
    # Load listener settings and reserve the port before starting MCP.
    config.load()
    with config.bind_socket() as listener:
        server = uvicorn.Server(config)
        server.capture_signals = nullcontext
        device = asyncio.create_task(server.serve(sockets=[listener]))
        try:
            await hub.run_http_async(transport="http", **hub_options)
        finally:
            if push.tasks or queue.running:
                await asyncio.gather(*push.tasks, *queue.running)
            server.should_exit = True
            with suppress(asyncio.CancelledError):
                await device
