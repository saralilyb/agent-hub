"""Fastmail Trash approval using the enrolled phone and Watch."""

import asyncio
import json
from contextlib import nullcontext, suppress
from pathlib import Path

import uvicorn
from fastmcp import Client
from fastmcp.exceptions import ToolError
from mcp.types import TextContent

from apns import DEFAULT_KEY_READER, PilotPush
from approvals import ApprovalQueue
from pilot_devices import (
    DeviceHostGuard,
    DeviceRegistry,
    device_app,
    device_control,
    registry_lock,
)

TRASH_TOOL = "fastmail_delete_email"


def result_object(result):
    if not result.is_error:
        if isinstance(result.structured_content, dict):
            return result.structured_content
        if (len(result.content) == 1
                and isinstance(result.content[0], TextContent)):
            value = json.loads(result.content[0].text)
            if isinstance(value, dict):
                return value
    raise ValueError("Unexpected Fastmail response")


class MailApprovals(ApprovalQueue):
    def __init__(self, upstream):
        super().__init__({TRASH_TOOL}, None, self.trash)
        self.upstream = upstream

    async def review(self, arguments):
        ids = arguments.get("ids")
        if (set(arguments) != {"ids"} or not isinstance(ids, list)
                or not 1 <= len(ids) <= 10
                or not all(isinstance(i, str) and 0 < len(i) <= 256
                           for i in ids)
                or len(set(ids)) != len(ids)):
            raise ToolError("Provide 1 to 10 distinct Fastmail message IDs.")
        items = []
        try:
            async with Client(self.upstream) as client:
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

    async def trash(self, tool, arguments):
        if tool != TRASH_TOOL:
            raise ValueError("Unexpected approved tool")
        async with Client(self.upstream) as client:
            result = await client.call_tool("delete_email", arguments)
        receipt = result_object(result)
        trashed = receipt.get("trashed")
        if (not isinstance(trashed, list)
                or sorted(trashed) != sorted(arguments["ids"])
                or receipt.get("notTrashed")):
            raise ValueError("Fastmail did not confirm every move to Trash")


async def serve(hub, hub_options, settings, policy):
    directory = Path(settings["device_dir"])
    with registry_lock(directory):
        registry = DeviceRegistry(directory)
        async with device_control(registry):
            await serve_with_registry(hub, hub_options, settings, policy,
                                      registry)


async def serve_with_registry(hub, hub_options, settings, policy, registry):
    directory = registry.directory
    queue = policy.approvals
    push = PilotPush(directory, registry, policy.audit, queue,
                     key_reader=settings.get("key_reader", DEFAULT_KEY_READER),
                     alert_body="Review the pending Fastmail Trash request.")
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
