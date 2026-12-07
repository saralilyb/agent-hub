"""Temporary access through the MCP, signed device, and local control APIs."""

import asyncio
import base64
import json
import os
import runpy
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp.exceptions import ToolError
from test_e2e import ROOT, _client, _free_port, _sha, _text, _wait_port
from test_hub import _base_config, hub
from test_pilot_devices import encoded, sign

from approvals import REQUEST_ACCESS_TOOL, DispatchAborted, canonical_json
from mail_approvals import SEND_TOOL
from pilot_devices import DeviceRegistry, device_app, device_control

GROUP = "fastmail-no-calendar"
REASON = "private context for the approval"
TOOLS = ["fastmail_delete_email", "fastmail_read_email", SEND_TOOL]


@pytest.fixture
def config(tmp_path):
    config = _base_config(tmp_path)
    config["hub"]["state_dir"] = str(tmp_path / "state")
    config["upstreams"]["fastmail"] = {"url": "http://127.0.0.1:1/mcp"}
    config["groups"][GROUP] = {"allow": TOOLS}
    config["agents"]["a1"]["requestable_groups"] = [GROUP, "todo-read"]
    config["agents"]["a2"]["disabled"] = True
    config["approvals"] = dict(host="127.0.0.1", port=19899,
                               device_dir=str(tmp_path))
    return config


@pytest.fixture
def watch(tmp_path):
    reader, approver = (ec.generate_private_key(ec.SECP256R1())
                        for _ in range(2))
    (tmp_path / "devices.json").write_text(json.dumps({
        "watch": {"read": encoded(reader), "approve": encoded(approver)},
        "phone": {"read": encoded(approver), "approve": encoded(reader),
                  "push": {"token": "beef", "updated": 0}},
    }))
    return reader, approver


async def post(client, op, key, item=None, status=200):
    stamp, nonce = str(int(time.time())), secrets.token_hex(16)
    data = dict(role="watch", time=stamp, nonce=nonce)
    fields = ()
    if item is not None:
        data.update(id=item["id"], digest=item["digest"])
        fields = (item["id"], item["digest"])
    data["signature"] = sign(key, op, "watch", stamp, nonce, *fields)
    response = await client.post(f"/approvals/{op}", json=data)
    assert response.status_code == status, response.text
    return response.json()


def policy_for(server):
    return next(m for m in server.middleware if isinstance(m, hub.Policy))


def test_validate_ceiling_and_disabled(config, capsys):
    agent = config["agents"]["a1"]
    agent["requestable_groups"] = ["unknown"]
    with pytest.raises(ValueError, match="requestable_groups: unknown group"):
        hub.validate_config(config)
    agent["requestable_groups"] = GROUP
    with pytest.raises(ValueError, match="must be a list of strings"):
        hub.validate_config(config)
    agent.update(read_only=True, requestable_groups=[GROUP])
    with pytest.raises(ValueError, match="read-only.*requestable_groups"):
        hub.validate_config(config)
    # Read-only classification is established by the expanded tool set.
    config["groups"]["read-alias"] = {"groups": ["todo-read"]}
    agent["requestable_groups"] = ["read-alias"]
    agent["disabled"] = 0
    with pytest.raises(ValueError, match="disabled must be true or false"):
        hub.validate_config(config)
    agent["disabled"] = True
    assert hub.check(config) == 0
    output = capsys.readouterr().out
    assert "a1: 1 tools read-only [disabled]" in output
    assert "requestable_groups: read-alias" in output


@pytest.mark.parametrize("collision", ["upstream", "group", "tool"])
def test_reject_reserved_access_tool_name(config, collision):
    match collision:
        case "upstream":
            config["upstreams"]["hub"] = config["upstreams"]["todoist"]
        case "group":
            config["groups"][REQUEST_ACCESS_TOOL] = {}
        case "tool":
            config["agents"]["a1"]["allow"] = [REQUEST_ACCESS_TOOL]
    with pytest.raises(ValueError, match=REQUEST_ACCESS_TOOL):
        hub.validate_config(config)


def test_jit_config_with_and_without_per_action_gates(config):
    config["approvals"]["agents"] = []
    with pytest.raises(ValueError, match="a1.*needs approval.*delete_email"):
        hub.validate_config(config)
    config["approvals"]["agents"] = ["a1"]
    hub.validate_config(config)
    # An approval listener can also serve JIT requests for an ungated upstream.
    del config["upstreams"]["fastmail"], config["upstreams"]["todoist"]
    config["groups"] = {"mail-view": {"allow": ["mail_read"]}}
    config["agents"]["a1"].update(allow=[], requestable_groups=["mail-view"])
    config["approvals"]["agents"] = []
    hub.validate_config(config)
    del config["approvals"]
    policy = policy_for(hub.build(config))
    assert not policy.allowed("a1", REQUEST_ACCESS_TOOL)
    assert not policy.allowed("a1", "mail_read")


def call_context(tool, arguments):
    return SimpleNamespace(message=SimpleNamespace(name=tool,
                                                    arguments=arguments))


async def unexpected_dispatch(_context):
    pytest.fail("this request must go through the approval queue")


@pytest.mark.parametrize("values,error", [
    ({"group": "other"}, hub.DENIED),
    ({"group": [GROUP]}, hub.DENIED),
    ({"group": "todo-read"}, "already allowed"),
    ({"duration_minutes": True}, "duration_minutes"),
    ({"duration_minutes": 4}, "duration_minutes"),
    ({"duration_minutes": 61}, "duration_minutes"),
    ({"duration_minutes": 15.0}, "duration_minutes"),
    ({"duration_minutes": "15"}, "duration_minutes"),
    ({"reason": ""}, "reason must contain"),
    ({"reason": "   "}, "reason must contain"),
    ({"reason": "x" * 201}, "reason must contain"),
    ({"reason": None}, "reason must contain"),
])
def test_access_request_validation_before_queue(config, values, error):
    policy = policy_for(hub.build(config))
    policy.agent = lambda: "a1"
    arguments = {"group": GROUP, "reason": REASON} | values
    with pytest.raises(ToolError, match=error) as exc:
        asyncio.run(policy.on_call_tool(
            call_context(REQUEST_ACCESS_TOOL, arguments), unexpected_dispatch,
        ))
    if error == hub.DENIED:
        assert str(exc.value) == hub.DENIED
    assert not policy.approvals.pending
    assert not policy.approvals.recent_requests


def test_signed_cooldown_rate_limit_and_wall_clock_expiry(config, watch):
    server = hub.build(config)
    policy = policy_for(server)
    policy.agent = lambda: "a1"
    assert policy.clock is time.time
    now = 1000
    policy.clock = policy.approvals.clock = lambda: now
    policy.approvals.requests_per_agent_per_hour = 2
    registry = DeviceRegistry(config["approvals"]["device_dir"])
    app = device_app(registry, policy.approvals, policy)
    reader, approver = watch

    async def request(reason, error="Approval pending"):
        ctx = call_context(REQUEST_ACCESS_TOOL, {"group": GROUP,
                           "reason": reason, "duration_minutes": 5})
        with pytest.raises(ToolError, match=error) as exc:
            await policy.on_call_tool(ctx, unexpected_dispatch)
        return str(exc.value)

    async def run():
        nonlocal now
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),
                                      base_url="http://localhost") as device:
            first = await request(REASON)
            assert first == await request(f" {REASON} ")
            item, = (await post(device, "pending", reader))["pending"]
            assert (await post(device, "deny", reader, item)) == {
                "outcome": "denied"}
            now += 299
            await request(REASON, "cooldown")
            now += 1
            await request(REASON)
            item, = (await post(device, "pending", reader))["pending"]
            assert (await post(device, "approve", approver, item)) == {
                "outcome": "succeeded"}
            grant, = policy.active_grants()
            assert grant["expires_at"] == 1600
            assert grant["remaining_seconds"] == 300
            assert policy.allowed("a1", TOOLS[0])
            assert policy.upstream_allowed("a1", "fastmail")
            now = 1600
            assert not policy.approval_allowed("a1", TOOLS[0])
            assert not policy.upstream_allowed("a1", "fastmail")
            now = 1599  # A pruned grant stays gone after a backward step.
            assert policy.active_grants() == []
            now = 4599
            await request(REASON, "hourly limit")
            now = 4600
            await request(REASON)

    asyncio.run(run())


def test_signed_approval_after_grant_expiry(config, watch, monkeypatch):
    config["hub"]["status"] = {"password": "env:JIT_EXPIRY_STATUS_PW"}
    monkeypatch.setenv("JIT_EXPIRY_STATUS_PW", "test-only")
    server = hub.build(config)
    policy = policy_for(server)
    policy.agent = lambda: "a1"
    queue = policy.approvals
    now = 1000
    policy.clock = queue.clock = lambda: now
    app = device_app(DeviceRegistry(config["approvals"]["device_dir"]),
                     queue, policy)

    async def review(_arguments):
        return None

    async def dispatch(*_args, **_kwargs):
        pytest.fail("the expired grant must not dispatch a write")

    queue.review = review
    queue.dispatch = dispatch
    tool = TOOLS[0]
    access = call_context(REQUEST_ACCESS_TOOL, {
        "group": GROUP, "reason": REASON, "duration_minutes": 5,
    })

    async def run():
        nonlocal now
        async with (
            httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),
                               base_url="http://localhost") as device,
            httpx2.AsyncClient(transport=httpx2.ASGITransport(
                app=server.http_app()), base_url="http://localhost",
                auth=("admin", "test-only")) as status,
        ):
            with pytest.raises(ToolError, match="Approval pending"):
                await policy.on_call_tool(access, unexpected_dispatch)
            grant, = (await post(device, "pending", watch[0]))["pending"]
            assert await post(device, "approve", watch[1], grant) == {
                "outcome": "succeeded"}
            with pytest.raises(ToolError, match="Approval pending"):
                await policy.on_call_tool(call_context(tool, {"ids": ["m1"]}),
                                          unexpected_dispatch)
            item, = (await post(device, "pending", watch[0]))["pending"]

            now += 301
            assert await post(device, "approve", watch[1], item) == {
                "outcome": "unauthorized"}
            assert item["id"] not in queue.pending
            assert "a1" not in queue.denied_until
            events = [e for e in policy.audit.read_tail()
                      if e["method"] == "approval"
                      and e.get("request_id") == item["id"]]
            assert [e["decision"] for e in events] == [
                "pending", "unauthorized",
            ]
            assert events[-1]["device"] == "watch"

            response = await status.get("/status/timeline.json")
            assert response.status_code == 200
            row, = [r for r in response.json()["timeline"]
                    if r["request_id"] == item["id"]]
            assert row["state"] == "unauthorized"
            assert row["device"] == "watch"
            assert row["decision_ms"] == row["total_ms"] >= 0
            assert row["dispatch_ms"] is None
            page = await status.get("/status")
            assert page.status_code == 200
            assert "<td>unauthorized</td><td>watch</td>" in page.text

            with pytest.raises(ToolError, match="Approval pending"):
                await policy.on_call_tool(access, unexpected_dispatch)
            fresh, = (await post(device, "pending", watch[0]))["pending"]
            assert fresh["id"] != grant["id"]

    asyncio.run(run())


@pytest.mark.parametrize("on_update", [False, True])
def test_read_only_grant_activation_rejects_writes(config, on_update):
    # Model inconsistent policy state to exercise the activation backstop.
    agents = config["agents"]
    groups = config["groups"]
    allow = {"a1": set()}
    reads = hub.read_tools(config)
    agents["a1"]["read_only"] = not on_update
    policy = hub.Policy(allow, reads, hub.Audit(config["hub"]["audit_log"]),
                        health=None, approvals=object(), agents=agents,
                        groups=groups)
    if on_update:
        agents["a1"]["read_only"] = True
        policy.update(allow, reads, agents=agents, groups=groups)

    arguments, review = policy.prepare_access_request("a1", {
        "group": GROUP, "reason": REASON,
    })
    with pytest.raises(DispatchAborted, match="cannot activate write grant"):
        policy.activate_grant("test-grant", {
            "agent": "a1", "arguments": arguments, "review": review,
        }, "watch")
    assert policy.active_grants() == []
    assert policy.audit.read_tail() == []


def test_grant_dispatch_rechecks_signed_tool_snapshot(config, watch):
    policy = policy_for(hub.build(config))
    policy.agent = lambda: "a1"
    app = device_app(DeviceRegistry(config["approvals"]["device_dir"]),
                     policy.approvals, policy)

    async def run():
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),
                                      base_url="http://localhost") as device:
            ctx = call_context(REQUEST_ACCESS_TOOL, {"group": GROUP,
                                                    "reason": REASON})
            with pytest.raises(ToolError, match="Approval pending"):
                await policy.on_call_tool(ctx, unexpected_dispatch)
            item, = (await post(device, "pending", watch[0]))["pending"]
            policy.group_tools[GROUP] |= {"fastmail_other_tool"}
            assert (await post(device, "approve", watch[1], item)) == {
                "outcome": "aborted"}
            assert policy.active_grants() == []

    asyncio.run(run())


def test_cutoff_aborts_claimed_approval_during_recheck(config, watch):
    config["agents"]["a1"]["allow"].append(SEND_TOOL)
    server = hub.build(config)
    policy = policy_for(server)
    policy.agent = lambda: "a1"  # A request that captured auth before cutoff.
    queue = policy.approvals
    app = device_app(DeviceRegistry(config["approvals"]["device_dir"]),
                     queue, policy)

    async def run():
        reviewing, resume = asyncio.Event(), asyncio.Event()

        async def review(_arguments):
            reviewing.set()
            await resume.wait()
            return None

        async def dispatch(*_args, **_kwargs):
            pytest.fail("cutoff must abort the claimed write")

        queue.review_send = review
        queue.dispatch = dispatch
        identifier = queue.request(policy.audit, "a1", SEND_TOOL,
                                   {"to": ["test@example.test"]})
        item = {"id": identifier, "digest": queue.pending[identifier].digest}
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app),
                                      base_url="http://localhost") as device:
            decision = asyncio.create_task(post(device, "approve", watch[1],
                                                item))
            try:
                await asyncio.wait_for(reviewing.wait(), timeout=2)
                policy.cutoff("a1")
                assert await server.auth.verify_token("tok-1") is None
                assert await server.auth.verify_token("tok-2") is None
                assert not policy.allowed("a2", "mail_read")
                assert not policy.approval_allowed("a1", SEND_TOOL)
                assert await policy.on_list_tools(
                    None, unexpected_dispatch) == []
                for tool in (SEND_TOOL, REQUEST_ACCESS_TOOL):
                    with pytest.raises(ToolError, match=hub.DENIED):
                        await policy.on_call_tool(call_context(tool, {}),
                                                  unexpected_dispatch)
                # Even clearing the cutoff cannot revive the claimed request.
                policy.update(policy.allow, policy.reads,
                              agents=config["agents"], groups=config["groups"])
                assert policy.allowed("a1", SEND_TOOL)
            finally:
                resume.set()
                assert await decision == {"outcome": "aborted"}

    asyncio.run(run())


def test_signed_elevation_over_http_and_unix_control(tmp_path, watch):
    # Darwin's Unix socket path limit requires a short directory name.
    with tempfile.TemporaryDirectory(prefix="hub-jit-", dir="/tmp") as path:
        exercise_live_hub(tmp_path, Path(path), watch)


def exercise_live_hub(tmp_path, directory, watch):
    hub_port, device_port, upstream_port = (_free_port() for _ in range(3))
    config = tmp_path / "hub.toml"
    (directory / "devices.json").write_bytes(
        (tmp_path / "devices.json").read_bytes())
    (directory / "apns.json").write_text('{"topic":"test.approvals"}')
    elevated, observer, disabled = (secrets.token_hex(32) for _ in range(3))
    tools = TOOLS[:2]
    config.write_text(f"""
[hub]
port = {hub_port}
state_dir = "state"
[hub.status]
password = "env:JIT_TEST_STATUS_PASSWORD"
[upstreams.fastmail]
url = "http://127.0.0.1:{upstream_port}/mcp"
[groups.{GROUP}]
allow = {json.dumps(tools)}
[agents.elevated]
token_sha256 = "{_sha(elevated)}"
requestable_groups = ["{GROUP}"]
[agents.observer]
token_sha256 = "{_sha(observer)}"
[agents.disabled]
token_sha256 = "{_sha(disabled)}"
requestable_groups = ["{GROUP}"]
disabled = true
[approvals]
host = "127.0.0.1"
port = {device_port}
tls = false
device_dir = {json.dumps(str(directory))}
agents = ["elevated", "disabled"]
""")
    env = {**os.environ, "FASTMCP_CHECK_FOR_UPDATES": "off",
           "JIT_TEST_STATUS_PASSWORD": "test-only"}
    base = f"http://127.0.0.1:{hub_port}"
    endpoint = {"url": base + "/mcp"}
    audit = tmp_path / "state/audit.jsonl"

    def ctl(*args):
        command = [sys.executable, str(ROOT / "hub.py"), *args,
                   "--config", str(config)]
        result = subprocess.run(command, capture_output=True, text=True,
                                timeout=10, env=env)
        assert result.returncode == 0, result.stderr
        return result.stdout

    async def run():
        async with (
            _client(endpoint, elevated) as agent,
            _client(endpoint, observer) as other,
            httpx2.AsyncClient(base_url=f"http://127.0.0.1:{device_port}")
            as device,
            httpx2.AsyncClient(base_url=base, auth=("admin", "test-only"))
            as status,
            httpx2.AsyncClient(base_url=base) as raw,
        ):
            async def timeline():
                response = await status.get("/status/timeline.json")
                assert response.status_code == 200
                assert REASON not in response.text
                return response.json()

            async def issue(tool, arguments):
                result = await agent.call_tool(tool, arguments,
                                               raise_on_error=False)
                assert result.is_error and "Approval pending" in _text(result)
                item, = (await post(device, "pending", watch[0]))["pending"]
                assert item["id"] in _text(result)
                return item

            async def request_grant(**kwargs):
                return await issue(REQUEST_ACCESS_TOOL, {
                    "group": GROUP, "reason": REASON, **kwargs,
                })

            async def approve(item):
                assert await post(device, "approve", watch[1], item) == {
                    "outcome": "succeeded"}
                return item["id"]

            async def rejected_token(token):
                response = await raw.post("/mcp", headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json, text/event-stream",
                }, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                assert response.status_code == 401

            async def deleted():
                result = await agent.call_tool(tools[1], {"id": "m1"})
                return json.loads(_text(result))["deleted"]

            [meta] = await agent.list_tools()
            assert meta.name == REQUEST_ACCESS_TOOL
            assert meta.annotations.read_only_hint is False
            assert await other.list_tools() == []
            other_call = await other.call_tool(REQUEST_ACCESS_TOOL, {
                "group": GROUP, "reason": REASON,
            }, raise_on_error=False)
            assert other_call.is_error and _text(other_call) == hub.DENIED
            await rejected_token(disabled)
            ungranted = await agent.call_tool(tools[1], {"id": "m1"},
                                              raise_on_error=False)
            assert ungranted.is_error and _text(ungranted) == hub.DENIED
            page = await status.get("/status")
            assert "<td>fastmail</td><td>header</td><td>-</td><td>-</td>" in (
                page.text)

            item = await request_grant(reason=f" {REASON} ")
            assert await request_grant() == item
            call = base64.b64decode(item["call"])
            fields = {"group": GROUP, "reason": REASON, "duration_minutes": 15}
            assert call == canonical_json({
                "agent": "elevated", "tool": REQUEST_ACCESS_TOOL,
                "arguments": fields,
                "review": {"action": "grant_access", "tools": tools, **fields},
            })
            assert item["digest"] == _sha(call.decode())
            async with asyncio.timeout(5):
                while True:
                    row, = (await timeline())["timeline"]
                    if row["apns"] == "accepted (200)":
                        break
                    await asyncio.sleep(0.02)
            await post(device, "approve", watch[0], item, status=403)
            assert (await timeline())["active_grants"] == []
            grant_id = await approve(item)
            assert {t.name for t in await agent.list_tools()} == {
                REQUEST_ACCESS_TOOL, *tools,
            }
            payload = await timeline()
            grant, = payload["active_grants"]
            assert grant.keys() == {"grant_id", "agent", "group", "device",
                                    "expires_at", "remaining_seconds",
                                    "tool_count"}
            assert grant["grant_id"] == grant_id
            assert grant["agent"] == "elevated" and grant["group"] == GROUP
            assert grant["device"] == "watch" and grant["tool_count"] == 2
            assert 0 < grant["remaining_seconds"] <= 900
            assert payload["disabled_agents"] == ["disabled"]
            page = await status.get("/status")
            assert grant_id in page.text and GROUP in page.text
            assert "Active Temporary Grants" in page.text
            assert REASON not in page.text
            shown, = json.loads(await asyncio.to_thread(ctl, "grants", "list"))
            assert shown.pop("remaining_seconds") <= grant["remaining_seconds"]
            assert shown == {k: v for k, v in grant.items()
                             if k not in {"expires_at", "remaining_seconds"}}
            assert not await deleted()
            per_action = await issue(tools[0], {"ids": ["m1"]})
            assert not await deleted()
            await approve(per_action)
            assert await deleted()
            results = await asyncio.to_thread(ctl, "grants", "revoke",
                                               "observer", grant_id)
            assert json.loads(results) == []
            results = await asyncio.to_thread(ctl, "grants", "revoke",
                                               "elevated", grant_id)
            assert json.loads(results) == [grant_id]
            assert [t.name for t in await agent.list_tools()] == [meta.name]
            revoke_all = await approve(await request_grant(duration_minutes=5))
            results = await asyncio.to_thread(ctl, "grants", "revoke",
                                               "elevated")
            assert json.loads(results) == [revoke_all]

            reload_grant = await approve(await request_grant())
            pending = await request_grant(duration_minutes=60)
            assert await asyncio.to_thread(ctl, "agents", "cutoff",
                                           "observer") == "Cut off observer.\n"
            before_reload = await timeline()
            assert before_reload["cutoff_agents"] == ["observer"]
            active, = before_reload["active_grants"]
            assert active["grant_id"] == reload_grant
            await asyncio.to_thread(ctl, "reload")
            payload = await timeline()
            assert payload["active_grants"] == payload["pending"] == []
            assert payload["cutoff_agents"] == []
            await post(device, "approve", watch[1], pending, status=403)
            assert [t.name for t in await agent.list_tools()] == [meta.name]

            cutoff_grant = await approve(await request_grant())
            pending = await issue(tools[0], {"ids": ["m2"]})
            assert await asyncio.to_thread(ctl, "agents", "cutoff",
                                           "elevated") == "Cut off elevated.\n"
            payload = await timeline()
            assert payload["active_grants"] == payload["pending"] == []
            assert payload["cutoff_agents"] == ["elevated"]
            assert "<td>cut off</td>" in (await status.get("/status")).text
            await post(device, "approve", watch[1], pending, status=403)
            await rejected_token(elevated)
            assert await other.list_tools() == []
            await asyncio.to_thread(ctl, "reload")
            assert (await timeline())["cutoff_agents"] == []
            assert [t.name for t in await agent.list_tools()] == [meta.name]

        log = audit.read_text()
        assert REASON not in log and '"arguments"' not in log
        events = [json.loads(line) for line in log.splitlines()]
        for tool, decision in ((tools[1], "allow"), (tools[0], "pending")):
            assert any(e["method"] == "tools/call" and e.get("tool") == tool
                       and e["decision"] == decision
                       and e.get("grant_id") == grant_id
                       and e.get("grant_group") == GROUP for e in events)
        reloaded, = [e for e in events if e.get("grant_id") == reload_grant
                     and e["decision"] == "revoked"]
        assert {k: v for k, v in reloaded.items() if k != "ts"} == {
            "method": "grant", "decision": "revoked", "agent": "elevated",
            "grant_id": reload_grant, "group": GROUP, "device": "watch",
            "reason": "reload",
        }
        lifted, = [e for e in events if e["decision"] == "cutoff_cleared"
                   and e["agent"] == "observer"]
        assert lifted["method"] == "agent"
        assert any(e["method"] == "grant" and e["decision"] == "revoked"
                   and e["grant_id"] == cutoff_grant for e in events)
        assert any(e["method"] == "agent" and e["decision"] == "cutoff"
                   and e["agent"] == "elevated" for e in events)
        assert any(e["method"] == "approval" and e["decision"] == "cancelled"
                   and e["request_id"] == pending["id"] for e in events)

    assert ctl("grants", "list") == "[]\n"
    upstream = subprocess.Popen([sys.executable,
                                 str(ROOT / "tests/test_fastmail_approvals.py"),
                                 str(upstream_port)], env=env)
    server = subprocess.Popen([sys.executable, __file__, str(ROOT / "hub.py"),
                               "serve", "--config", str(config)], env=env)
    try:
        _wait_port(upstream_port, upstream)
        _wait_port(device_port, server)
        _wait_port(hub_port, server)
        asyncio.run(run())
    finally:
        for process in (server, upstream):
            if process.poll() is None:
                process.terminate()
            process.wait(timeout=10)
    assert ctl("grants", "list") == "[]\n"


def test_emergency_cli_works_with_invalid_policy(config, capsys):
    policy = policy_for(hub.build(config))
    arguments, review = policy.prepare_access_request("a1", {
        "group": GROUP, "reason": REASON,
    })
    policy.activate_grant("test-grant", {
        "agent": "a1", "arguments": arguments, "review": review,
    }, "watch")

    async def run(directory):
        cfg_path = directory / "hub.toml"
        cfg_path.write_text("""
[hub]
state_dir = "state"
[approvals]
device_dir = "."
[upstreams.mail]
url = "https://example.test/mcp"
[groups.broken]
groups = ["missing"]
[agents.a1]
token_sha256 = "incomplete"
""")
        assert hub.main(["check", "--config", str(cfg_path)]) == 1
        assert "unknown group 'missing'" in capsys.readouterr().err
        cli = ["--config", str(cfg_path)]
        async with device_control(DeviceRegistry(directory), policy):
            assert await asyncio.to_thread(hub.main, [
                *cli, "grants", "revoke", "a1", "test-grant",
            ]) == 0
            assert json.loads(capsys.readouterr().out) == ["test-grant"]
            assert policy.active_grants() == []

            assert await asyncio.to_thread(hub.main, [
                *cli, "agents", "cutoff", "a1",
            ]) == 0
            assert capsys.readouterr().out == "Cut off a1.\n"
            assert policy.cutoff_agents == {"a1"}

            assert await asyncio.to_thread(hub.main, [
                *cli, "devices", "list",
            ]) == 0
            assert capsys.readouterr().out == "No enrolled devices.\n"

    # Keep the Unix socket path below Darwin's limit.
    with tempfile.TemporaryDirectory(prefix="hub-cli-", dir="/tmp") as path:
        asyncio.run(run(Path(path)))


def test_live_control_reports_missing_socket(tmp_path):
    with pytest.raises(ValueError, match="running hub has no .*control socket"):
        hub.device_command(tmp_path, "grants list", hub_running=lambda: True)
    with pytest.raises(ValueError, match="hub is not running"):
        hub.device_command(tmp_path, "agents cutoff a1",
                           hub_running=lambda: False)


if __name__ == "__main__":
    from apns import PilotPush

    # Exercise the real APNs pipeline up to its provider transport.
    def accepted(token, jwt, topic, identifier, expiry, payload):
        assert jwt == "test-jwt" and token == "beef"
        assert payload["id"] == identifier and expiry > time.time()
        assert payload["digest"] and REASON not in json.dumps(payload)
        assert topic == "test.approvals"
        return 200, {}

    PilotPush.sign = lambda self, config: "test-jwt"
    PilotPush.post = staticmethod(accepted)
    sys.argv = sys.argv[1:]
    runpy.run_path(sys.argv[0], run_name="__main__")
