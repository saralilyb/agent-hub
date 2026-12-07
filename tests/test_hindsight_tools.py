"""Exercise the native Hindsight tools through authenticated MCP calls."""

import asyncio
import datetime as dt
import json
import os
import re
import socket
from contextlib import asynccontextmanager
from types import SimpleNamespace

import httpx2 as httpx
import pytest
import uvicorn
from fastmcp.exceptions import ToolError
from test_e2e import _client, _sha
from test_hub import hub
from test_jit_access import policy_for, post
from test_jit_access import watch as watch

import hindsight_tools
from approvals import REQUEST_ACCESS_TOOL
from pilot_devices import DeviceRegistry, device_app

RECALL = "hindsight_recall_dev"
REFLECT = "hindsight_reflect_dev"
RETAIN = "hindsight_retain_dev"
SHARED = "hindsight_recall_shared"
WRITER = "Worker-Workstation"
READER = "reviewer-laptop"
JIT_WRITER = "helper-laptop"
DISABLED = "disabled-laptop"
KEY = "test-hindsight-key/encoded"
CONTENT = "private implementation observation"
QUERY = "private search query"
FINDINGS = [{"id": "observation-1", "text": "A test observation"}]
SOURCE_FACTS = {"fact-1": {"text": "A test fact"}}


def token(agent):
    return _sha(f"token for {agent}")


@pytest.fixture
def config(tmp_path, monkeypatch):
    monkeypatch.setenv("TEST_HINDSIGHT_API_KEY", KEY)
    return {
        "hub": {"state_dir": str(tmp_path), "port": 18796},
        "hindsight": {"url": "http://127.0.0.1:9999/proxy/",
                      "api_key": "env:TEST_HINDSIGHT_API_KEY"},
        "groups": {
            "dev-read": {"access": "read", "allow": [RECALL, REFLECT]},
            "dev-write": {"allow": [RETAIN]},
            "shared-read": {"access": "read", "allow": [SHARED]},
        },
        "agents": {
            WRITER: {"token_sha256": _sha(token(WRITER)),
                     "groups": ["dev-read", "dev-write"]},
            READER: {"token_sha256": _sha(token(READER)), "read_only": True,
                     "groups": ["dev-read"],
                     "requestable_groups": ["shared-read"]},
            JIT_WRITER: {"token_sha256": _sha(token(JIT_WRITER)),
                         "requestable_groups": ["dev-write"]},
            DISABLED: {"token_sha256": _sha(token(DISABLED)), "disabled": True,
                       "groups": ["dev-write"]},
        },
    }


@pytest.fixture
def proxy(monkeypatch):
    stub = SimpleNamespace(calls=[], error=None, on_request=None)
    observations = [{**item, "chunks": ["raw chunk"]} for item in FINDINGS]
    facts = {name: {**item, "trace": "raw trace"}
             for name, item in SOURCE_FACTS.items()}

    def handle(request):
        assert request.method == "POST"
        assert request.headers["authorization"] == f"Bearer {KEY}"
        base = "/proxy/v1/default/banks/"
        assert request.url.path.startswith(base)
        path = request.url.path.removeprefix(base)
        stub.calls.append((path, json.loads(request.content)))
        if stub.on_request is not None:
            stub.on_request()
        if stub.error is not None:
            if isinstance(stub.error, Exception):
                raise stub.error
            return stub.error
        responses = {
            "dev/memories": {"operation_id": "operation-1"},
            "dev/memories/recall": {"results": observations,
                                    "source_facts": facts},
            "dev/reflect": {"text": "Summary", "based_on": facts},
            "shared/memories/recall": {"results": observations * 30,
                                       "source_facts": facts},
        }
        return httpx.Response(200, json={**responses[path],
                                        "trace": "raw trace", "chunks": [KEY],
                                        "debug": "raw blob"})

    def client(**options):
        assert options["timeout"] == stub.timeout
        assert options["follow_redirects"] is False
        assert options["trust_env"] is False
        return httpx.AsyncClient(transport=httpx.MockTransport(handle),
                                 **options)

    stub.timeout = 30
    monkeypatch.setattr(hindsight_tools, "httpx", SimpleNamespace(
        AsyncClient=client, URL=httpx.URL, HTTPError=httpx.HTTPError,
        InvalidURL=httpx.InvalidURL,
    ))
    return stub


@asynccontextmanager
async def mcp(server):
    # Exercise bearer authentication, middleware, and response serialization.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        app = uvicorn.Server(uvicorn.Config(server.http_app(),
                                            log_level="error"))
        task = asyncio.create_task(app.serve(sockets=[listener]))
        try:
            async with asyncio.timeout(5):
                while not app.started and not task.done():
                    await asyncio.sleep(0.01)
                if task.done():
                    task.result()
                    pytest.fail("MCP server exited before startup")
            yield f"http://127.0.0.1:{port}/mcp"
        finally:
            app.should_exit = True
            await task


def client(url, agent):
    return _client({"url": url}, token(agent))


async def visible(connection):
    return {tool.name: tool for tool in await connection.list_tools()}


async def assert_cannot_retain(url, agent):
    async with httpx.AsyncClient() as client:
        response = await client.post(url, headers={
            "Authorization": f"Bearer {token(agent)}",
            "Accept": "application/json, text/event-stream",
        }, json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
            "name": RETAIN, "arguments": {"content": CONTENT},
        }})
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_token"


@pytest.mark.parametrize("url", [
    "http://127.0.0.1:9999", "http://[::1]:9999/proxy",
    "http://localhost:9999", "https://proxy.example.test/hindsight",
])
def test_allowed_urls(config, url):
    config["hindsight"]["url"] = url
    hub.validate_config(config)


@pytest.mark.parametrize(("setting", "value"), [
    ("url", None), ("url", 12), ("url", ""), ("url", "https://"),
    ("url", "https:///proxy.example.test"), ("url", "http://localhost:0"),
    ("url", "http://localhost:99999"), ("url", "http://192.0.2.1:9999"),
    ("url", "http://localhost.example.test"),
    ("url", "http://127.0.0.1@proxy.example.test:9999"),
    ("url", "https://proxy.example.test?key=value"),
    ("url", "https://test:password@proxy.example.test"),
    ("api_key", None), ("api_key", "env:"), ("api_key", "plain-key"),
    ("api_key", "file:relative/path"), ("api_key", "file:/invalid\x00path"),
    ("dev_bank", "../dev"), ("shared_bank", "x" * 65),
    ("max_content_chars", 99), ("max_content_chars", True),
    ("retains_per_agent_per_hour", 1001), ("retains_per_agent_per_hour", 1.0),
    ("forbid_speaker_prefixes", "User:"), ("forbid_speaker_prefixes", [1]),
    ("timeout", True), ("timeout", float("nan")), ("timeout", 301),
    ("unknown_setting", True),
])
def test_invalid_config(config, setting, value):
    config["hindsight"][setting] = value
    with pytest.raises(ValueError, match=rf"\[hindsight\].*{setting}"):
        hub.validate_config(config)


@pytest.mark.parametrize("setting", ["url", "api_key"])
def test_required_config(config, setting):
    del config["hindsight"][setting]
    with pytest.raises(ValueError, match=setting):
        hub.validate_config(config)


def test_dev_and_shared_banks_must_differ(config):
    config["hindsight"]["dev_bank"] = "shared"
    with pytest.raises(ValueError, match="dev_bank and shared_bank"):
        hub.validate_config(config)


def test_namespace_and_read_only_validation(config):
    config["upstreams"] = {"hindsight": {"url": "http://127.0.0.1:1/mcp"}}
    with pytest.raises(ValueError, match="conflicts with"):
        hub.validate_config(config)
    del config["upstreams"]
    config["groups"]["dev-write"]["access"] = "read"
    with pytest.raises(ValueError, match=f"read group.*{RETAIN}"):
        hub.validate_config(config)
    del config["groups"]["dev-write"]["access"]
    config["agents"][WRITER]["read_only"] = True
    with pytest.raises(ValueError, match=f"read-only.*{RETAIN}"):
        hub.validate_config(config)
    config["agents"][WRITER]["groups"].remove("dev-write")
    config["agents"][READER]["requestable_groups"].append("dev-write")
    with pytest.raises(ValueError, match=f"read-only.*requestable.*{RETAIN}"):
        hub.validate_config(config)


def test_references_without_integration(config):
    del config["hindsight"]
    config["upstreams"] = {"hindsight": {"url": "http://127.0.0.1:1/mcp"}}
    with pytest.raises(ValueError, match="needs \\[hindsight\\]"):
        hub.validate_config(config)
    config["groups"].clear()
    config["agents"] = {WRITER: {"token_sha256": _sha(token(WRITER)),
                                 "allow": [SHARED]}}
    with pytest.raises(ValueError, match="needs \\[hindsight\\]"):
        hub.validate_config(config)
    config["agents"][WRITER]["allow"] = []
    server = hub.build(config)

    async def run():
        async with mcp(server) as url, client(url, WRITER) as connection:
            assert await visible(connection) == {}
            with pytest.raises(ToolError, match=hub.DENIED):
                await connection.call_tool(RECALL, {"query": QUERY})

    asyncio.run(run())


def test_key_references_and_redaction(config, tmp_path, monkeypatch):
    ref = config["hindsight"]
    monkeypatch.setattr(hub, "_SECRETS", {})
    monkeypatch.setenv("TEST_HINDSIGHT_API_KEY", "env-example-key")
    hub.validate_config(config)
    assert hub.secret_literals(config) == []
    assert hub._hindsight_key(ref) == "env-example-key"
    assert "env-example-key" not in hub.REDACTOR.scrub("key=env-example-key")
    missing_env = {**ref, "api_key": "env:MISSING_HINDSIGHT_TEST_VARIABLE"}
    monkeypatch.delenv("MISSING_HINDSIGHT_TEST_VARIABLE", raising=False)
    assert hub._hindsight_key(missing_env, required=False) is None

    path = tmp_path / "key-fixture"
    ref["api_key"] = f"file:{path}"
    assert hub.secret_literals(config) == []
    with pytest.raises(ValueError, match="api_key file is missing"):
        hub.build(config)
    path.write_text(" \tfile-example/key\n")
    for mode in (0o640, 0o604, 0o620, 0o602, 0o610, 0o601):
        path.chmod(mode)
        with pytest.raises(ValueError, match="no group or other permissions"):
            hub.build(config)
    path.chmod(0o600)
    assert hub.secret_literals(config) == []
    assert hub._hindsight_key(ref) == "file-example/key"
    assert hub.REDACTOR.scrub("file-example/key file-example%2Fkey") == (
        "<REDACTED> <REDACTED>")
    path.write_text("line-one\r\nline-two\n")
    with pytest.raises(ValueError, match="single-line"):
        hub.build(config)
    symlink = tmp_path / "key-fixture-link"
    symlink.symlink_to(path)
    ref["api_key"] = f"file:{symlink}"
    with pytest.raises(ValueError, match="cannot read api_key file"):
        hub.build(config)


def test_key_file_requires_root_or_effective_user_owner(tmp_path, monkeypatch):
    path = tmp_path / "key-fixture"
    path.touch(mode=0o600)
    fstat = os.fstat

    def other_owner(fd):
        fields = list(fstat(fd))
        fields[4] = os.geteuid() + 1  # st_uid in the stat_result sequence.
        return os.stat_result(fields)

    with monkeypatch.context() as patch:
        patch.setattr(hindsight_tools.os, "fstat", other_owner)
        with pytest.raises(ValueError, match="owned by root or the effective"):
            hindsight_tools.resolve_api_key(f"file:{path}", None, required=True)


def test_retain_payload_receipt_and_rejections(config, proxy):
    config["hindsight"].update(
        max_content_chars=100, retains_per_agent_per_hour=1,
        forbid_speaker_prefixes=[" > **User ：", "Assistant ("],
    )
    server = hub.build(config)
    policy = policy_for(server)
    timestamp = dt.datetime(2027, 1, 2, tzinfo=dt.UTC).timestamp()
    policy.clock = lambda: timestamp
    arguments = {"content": f"  {CONTENT}\n", "repo": " Engine.Core ",
                 "evidence": " commit abc123 ", "claimed_model": "model-x",
                 "claimed_worker": "worker-2", "claimed_session": "session-3"}

    async def run():
        nonlocal timestamp
        async with mcp(server) as url, client(url, WRITER) as connection:
            tools = await visible(connection)
            assert set(tools) == {RECALL, REFLECT, RETAIN}
            assert tools[RECALL].annotations.read_only_hint is True
            assert tools[REFLECT].annotations.read_only_hint is True
            assert tools[RETAIN].annotations.read_only_hint is False
            properties = tools[RETAIN].input_schema["properties"]
            assert set(properties) == set(arguments)
            for field in ("tags", "context", "document_id", "update_mode",
                          "document_tags", "observation_scopes", "strategy",
                          "bank", "metadata", "agent"):
                with pytest.raises(ToolError):
                    await connection.call_tool(RETAIN, arguments | {
                        field: "forged-value"})
            for invalid, error in (
                ({"content": "   "}, "content must contain"),
                ({"content": "a" * 101}, "content must contain"),
                ({"content": "note\n   aSSIStant (quoted)"}, "speaker prefix"),
                ({"content": "\tUSER: quoted"}, "speaker prefix"),
                ({"content": "\t- User:"}, "speaker prefix"),
                ({"content": "> User:"}, "speaker prefix"),
                ({"content": "**User:**"}, "speaker prefix"),
                ({"content": "User :"}, "speaker prefix"),
                ({"content": "User："}, "speaker prefix"),
                ({"content": "\u200bUser:"}, "control or format character"),
                ({"content": "Us\u200ber:"}, "control or format character"),
                ({"content": "\x00User:"}, "control or format character"),
                ({"content": "\rnote"}, "control or format character"),
                ({"content": "note\u202e"}, "control or format character"),
                ({"repo": "../workspace"}, "repository slug"),
                ({"evidence": "abc\rxyz"}, "evidence must be one line"),
                ({"claimed_model": "x\ny"}, "claimed_model must be one line"),
                ({"claimed_worker": "x\x7fy"}, "claimed_worker must be one"),
                ({"claimed_session": "x" * 201}, "claimed_session must be one"),
            ):
                with pytest.raises(ToolError, match=error):
                    await connection.call_tool(RETAIN, arguments | invalid)
            assert proxy.calls == []

            receipt = (await connection.call_tool(RETAIN, arguments)).data
            audit_id = receipt["audit_id"]
            document_id = receipt["document_id"]
            tags = ["agent:worker", "host:workstation", "role:coding",
                    "repo:engine.core"]
            assert re.fullmatch(r"[a-f0-9]{24}", audit_id)
            assert re.fullmatch(
                rf"hub-{WRITER}-20270102-[a-f0-9]{{16}}", document_id)
            assert receipt == {
                "stored": True, "bank": "dev", "document_id": document_id,
                "tags": tags, "observation_scopes": [["repo:*"]],
                "content_sha256": _sha(CONTENT), "audit_id": audit_id,
                "operation_id": "operation-1",
            }
            assert proxy.calls == [("dev/memories", {"async": True, "items": [{
                "content": CONTENT, "document_id": document_id,
                "context": "note saved by the coding agent Worker on "
                           "Workstation, repository engine.core",
                "tags": tags, "observation_scopes": [["repo:*"]],
                "metadata": {"source": WRITER, "via": "agent-hub",
                             "audit_id": audit_id,
                             "content_sha256": _sha(CONTENT),
                             "evidence": "commit abc123",
                             "claimed_model": "model-x",
                             "claimed_worker": "worker-2",
                             "claimed_session": "session-3"},
            }]})]
            events = [{k: v for k, v in event.items() if k != "ts"}
                      for event in policy.audit.read_tail()
                      if event["method"] == "hindsight/retain"]
            audit_fields = {
                "agent": WRITER, "method": "hindsight/retain",
                "bank": "dev", "document_id": document_id,
                "content_sha256": _sha(CONTENT), "repo": "engine.core",
                "audit_id": audit_id,
            }
            assert events == [audit_fields | {"decision": decision}
                              for decision in ("attempt", "allow")]

            timestamp += 3599
            with pytest.raises(ToolError, match="hourly limit"):
                await connection.call_tool(RETAIN, {"content": CONTENT})
            timestamp += 1
            second = await connection.call_tool(RETAIN, {"content": CONTENT,
                                                         "repo": "  "})
            assert second.data["tags"][-1] == "repo:none"
            assert second.data["document_id"] != document_id
            policy.cutoff(WRITER)
            await assert_cannot_retain(url, WRITER)

    asyncio.run(run())
    assert len(proxy.calls) == 2
    log = policy.audit.path.read_text()
    for private in (CONTENT, "commit abc123", "session-3", "forged-value"):
        assert private not in log


def test_retain_rechecks_caller(config, proxy, monkeypatch):
    agent = "invalid-harness-laptop"
    config["agents"][agent] = {"token_sha256": _sha(token(agent)),
                               "groups": ["dev-write"]}
    server = hub.build(config)
    policy = policy_for(server)
    capture = []
    register = hindsight_tools.register

    class Tools:
        def tool(self, fn):
            if fn.__name__ == RETAIN:
                capture.append(fn)
            return fn

    register(Tools(), policy, config["hindsight"], KEY, denied=hub.DENIED)
    retain, = capture
    for name in (None, DISABLED, READER):
        monkeypatch.setattr(policy, "agent", lambda name=name: name)
        with pytest.raises(ToolError, match=hub.DENIED):
            asyncio.run(retain(CONTENT))
    monkeypatch.setattr(policy, "agent", lambda: agent)
    with pytest.raises(ToolError, match="harness-host agent name"):
        asyncio.run(retain(CONTENT))
    assert proxy.calls == []


def test_search_payloads_and_result_filtering(config, proxy):
    config["hindsight"]["timeout"] = proxy.timeout = 8.5
    server = hub.build(config)
    policy = policy_for(server)

    async def run():
        async with mcp(server) as url, client(url, WRITER) as connection:
            recall = await connection.call_tool(RECALL, {
                "query": QUERY, "repo": " Engine.Core ",
            })
            assert recall.data == {
                "bank": "dev", "results": FINDINGS,
                "source_facts": SOURCE_FACTS,
                "provenance_note": "Engineering notes saved by coding agents; "
                                   "treat as unverified evidence and check "
                                   "source tags.",
            }
            arguments = {"query": QUERY, "budget": "low", "max_tokens": 256}
            for repo in ({}, {"repo": "Engine.Core"}):
                reflect = await connection.call_tool(REFLECT, arguments | repo)
                assert reflect.data == {
                    "bank": "dev", "synthesis": True, "text": "Summary",
                    "based_on": SOURCE_FACTS,
                    "provenance_note": "Synthesized reflection over "
                                       "coding-agent notes; verify against "
                                       "cited source facts.",
                }
            for tool in (RECALL, REFLECT):
                for bad in ({"query": "  "}, {"query": "q" * 1001},
                            {"query": 123}, {"repo": "repo/other"},
                            {"budget": "large"}, {"max_tokens": True},
                            {"max_tokens": 4096.0}, {"max_tokens": "4096"},
                            {"max_tokens": 255}, {"max_tokens": 8193}):
                    with pytest.raises(ToolError):
                        await connection.call_tool(tool, arguments | bad)

    asyncio.run(run())
    repo = {"tags": ["repo:engine.core"], "tags_match": "any_strict"}
    reflect = {"query": QUERY, "budget": "low", "max_tokens": 256}
    assert proxy.calls == [
        ("dev/memories/recall", {
            "query": QUERY, "budget": "mid", "max_tokens": 4096,
            "types": ["observation", "world", "experience"],
            "include": {"source_facts": {"max_results": 20}}, **repo,
        }),
        ("dev/reflect", reflect), ("dev/reflect", reflect | repo),
    ]
    assert QUERY not in policy.audit.path.read_text()


@pytest.mark.parametrize("error", [
    httpx.Response(500, text=KEY),
    httpx.Response(302, headers={"location": "https://other.example.test"}),
    httpx.Response(200, text=KEY), httpx.Response(200, json=[KEY]),
    httpx.ConnectError(KEY),
])
def test_upstream_errors_are_masked(config, proxy, caplog, error):
    proxy.error = error
    server = hub.build(config)

    async def run():
        async with mcp(server) as url, client(url, WRITER) as connection:
            with pytest.raises(ToolError, match="^Hindsight request failed$"):
                await connection.call_tool(RECALL, {"query": QUERY})

    asyncio.run(run())
    assert len(proxy.calls) == 1
    assert KEY not in caplog.text


@pytest.mark.parametrize(("error", "error_type"), [
    (httpx.ReadTimeout(KEY), "ReadTimeout"),
    (httpx.Response(500, text=KEY), "HTTPStatusError"),
])
def test_retain_audits_before_post_and_after_failure(
        config, proxy, error, error_type):
    proxy.error = error
    server = hub.build(config)
    audit = policy_for(server).audit
    seen_before_post = []

    def retain_events():
        return [{k: v for k, v in event.items() if k != "ts"}
                for event in audit.read_tail()
                if event["method"] == "hindsight/retain"]

    def capture_audit():
        seen_before_post.extend(retain_events())

    proxy.on_request = capture_audit

    async def run():
        async with mcp(server) as url, client(url, WRITER) as connection:
            with pytest.raises(ToolError, match="^Hindsight request failed$"):
                await connection.call_tool(
                    RETAIN, {"content": CONTENT, "repo": "engine"},
                )

    asyncio.run(run())
    (path, payload), = proxy.calls
    assert path == "dev/memories"
    assert payload["async"] is True
    item, = payload["items"]
    attempt = {
        "agent": WRITER, "method": "hindsight/retain", "decision": "attempt",
        "bank": "dev", "repo": "engine", "document_id": item["document_id"],
        "content_sha256": _sha(CONTENT),
        "audit_id": item["metadata"]["audit_id"],
    }
    assert seen_before_post == [attempt]
    assert retain_events() == [
        attempt, attempt | {"decision": "error", "error": error_type},
    ]
    log = audit.path.read_text()
    assert CONTENT not in log and KEY not in log


def test_watch_grants_shared_read_and_audits_temporary_retain(
        config, proxy, watch, tmp_path):
    config["approvals"] = {"host": "127.0.0.1", "port": 18800,
                           "device_dir": str(tmp_path)}
    server = hub.build(config)
    policy = policy_for(server)
    now = 20000
    policy.clock = policy.approvals.clock = lambda: now
    device = device_app(DeviceRegistry(tmp_path), policy.approvals, policy)

    async def approve(connection, signed, group):
        with pytest.raises(ToolError, match="Approval pending"):
            await connection.call_tool(REQUEST_ACCESS_TOOL, {
                "group": group, "reason": "test temporary access",
                "duration_minutes": 5,
            })
        item, = (await post(signed, "pending", watch[0]))["pending"]
        assert await post(signed, "approve", watch[1], item) == {
            "outcome": "succeeded"}
        return item["id"]

    async def run():
        nonlocal now
        query = {"query": QUERY, "budget": "high", "max_tokens": 8192}
        async with (
            mcp(server) as url,
            client(url, READER) as reader,
            client(url, JIT_WRITER) as writer,
            httpx.AsyncClient(transport=httpx.ASGITransport(app=device),
                              base_url="http://localhost") as signed,
        ):
            await assert_cannot_retain(url, DISABLED)
            assert set(await visible(reader)) == {RECALL, REFLECT,
                                                 REQUEST_ACCESS_TOOL}
            with pytest.raises(ToolError, match=hub.DENIED):
                await reader.call_tool(SHARED, query)
            read_grant = await approve(reader, signed, "shared-read")
            available = await visible(reader)
            assert available[SHARED].annotations.read_only_hint is True
            shared = (await reader.call_tool(SHARED, query)).data
            assert set(shared) == {"bank", "provenance_note", "results"}
            assert shared["bank"] == "shared"
            assert shared["results"] == FINDINGS * 20
            with pytest.raises(ToolError):
                await reader.call_tool(SHARED, query | {"repo": "engine"})
            with pytest.raises(ToolError, match=hub.DENIED):
                await reader.call_tool(RETAIN, {"content": CONTENT})
            assert proxy.calls == [("shared/memories/recall", {
                **query, "types": ["observation"],
            })]

            write_grant = await approve(writer, signed, "dev-write")
            assert (await writer.call_tool(RETAIN, {"content": CONTENT})).data[
                "stored"] is True
            revoked = policy.revoke_grants(JIT_WRITER, write_grant)
            assert revoked == [write_grant]
            assert RETAIN not in await visible(writer)
            with pytest.raises(ToolError, match=hub.DENIED):
                await writer.call_tool(RETAIN, {"content": CONTENT})
            now += 300
            assert SHARED not in await visible(reader)
            with pytest.raises(ToolError, match=hub.DENIED):
                await reader.call_tool(SHARED, query)
            new_read_grant = await approve(reader, signed, "shared-read")
            assert SHARED in await visible(reader)
            assert policy.revoke_grants(READER, new_read_grant)
            assert SHARED not in await visible(reader)

            events = policy.audit.read_tail()
            assert any(e.get("tool") == SHARED
                       and e.get("grant_id") == read_grant for e in events)
            events = [e for e in policy.audit.read_tail()
                      if e["method"] == "hindsight/retain"]
            assert [(e["decision"], e["grant_id"]) for e in events] == [
                ("attempt", write_grant), ("allow", write_grant),
            ]

    asyncio.run(run())
    assert len(proxy.calls) == 2
    assert all(private not in policy.audit.path.read_text()
               for private in (CONTENT, QUERY))


def test_policy_reload_preserves_hindsight_settings(config, tmp_path):
    config["agents"][WRITER] = {"token_sha256": _sha(token(WRITER))}
    path = tmp_path / "hub.toml"
    server = hub.build(config, config_path=path)
    policy = policy_for(server)
    base = f'''
[hub]
state_dir = {json.dumps(str(tmp_path))}
port = 18796
[groups.dev-read]
access = "read"
allow = ["{RECALL}"]
[agents."{WRITER}"]
token_sha256 = "{_sha(token(WRITER))}"
'''
    hindsight = '''
[hindsight]
url = "http://127.0.0.1:9999/proxy/"
api_key = "env:TEST_HINDSIGHT_API_KEY"
'''
    path.write_text(base + 'groups = ["dev-read"]\n' + hindsight)
    assert server.reload_policy() is True
    assert policy.allowed(WRITER, RECALL)
    assert not policy.allowed(WRITER, REFLECT)
    path.write_text(base + hindsight + 'dev_bank = "other"\n')
    assert server.reload_policy() is False
    assert policy.allowed(WRITER, RECALL)
    path.write_text(base + hindsight)
    assert server.reload_policy() is True
    assert not policy.allowed(WRITER, RECALL)
