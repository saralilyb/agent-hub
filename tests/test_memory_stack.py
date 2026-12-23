"""Full MCP, socket and HTTP exercise without any production credentials."""

import asyncio
import json
import os
import shutil
import sys
import uuid
from hashlib import file_digest
from pathlib import Path

import pytest
from context_stack import (
    ALTERNATE,
    BANK,
    NOTE,
    TOPIC,
    Server,
    hub_config,
    settings,
    stack,
)
from fastmcp.exceptions import ToolError
from native_memory_fixture import local_model
from test_hub import hub

from clients.memory import broker
from clients.memory.registry import Registration
from clients.memory.task import Task
from memory_proxy.guards import Refused


def registration(runtime, root, engine, executable, bank=BANK):
    home, profile, diag = [
        root.parent / name
        for name in (
            "home-" + engine,
            "profile-" + engine,
            "diag-" + engine,
        )
    ]
    for path in (home, profile, diag):
        path.mkdir(mode=0o700, exist_ok=True)
    with executable.open("rb") as stream:
        pin = file_digest(stream, "sha256").hexdigest()
    return Registration(
        root,
        "",
        engine + "-athena",
        "athena",
        bank,
        engine,
        executable,
        pin,
        home,
        profile,
        runtime.hub,
        runtime.proxy,
        "AGENT_MEMORY_HUB",
        "AGENT_MEMORY_ISSUER",
        True,
        diag,
    )


def new_task(
    runtime,
    root,
    engine="codex",
    bank=BANK,
    *,
    read_only=False,
    executable=None,
):
    reg = registration(
        runtime, root, engine, executable or Path(sys.executable), bank
    )
    return Task(
        reg,
        runtime.keys.hub_tokens[engine],
        runtime.keys.issuers[engine, bank],
        TOPIC,
        read_only=read_only,
    )


def exercise(runtime, root, api):
    task = new_task(runtime, root)
    assert set(task.tools) == {
        "hub_whoami",
        "hindsight_recall",
        "hindsight_reflect",
        "hindsight_retain",
    }
    task.started(str(uuid.uuid4()))
    request = "hindsight_recall", {"query": TOPIC}
    for key, grant in [
        (task.bearer, None),
        (task.bearer, "0" * 64),
        (runtime.keys.hub_tokens["claude"], task.launch["grant"]),
    ]:
        with pytest.raises(ToolError):
            broker.hub(runtime.hub, key, grant, request)
    with pytest.raises(ToolError):
        task._tool("hindsight_retain_dev", {"content": "unbound"})
    with pytest.raises(ToolError):
        task._tool("hindsight_recall", {"bank": ALTERNATE, "query": TOPIC})
    name = "hub_whoami"
    start = task.dispatch(name, {})
    assert start["principal"] == "codex-athena"
    assert start["bank"] == BANK
    assert "DO_NOT_SHOW" not in str(start)
    assert start["opening"]["originals"][0]["text"] == api.marker
    assert start["untrusted_advice"]["cited"]
    assert start["originals"][0]["text"] == api.marker
    with pytest.raises(Refused):
        task.dispatch("hindsight_retain", NOTE)
    again = task.dispatch("hub_whoami", {})
    assert not again.get("untrusted_advice")
    assert not again["originals"]
    with pytest.raises(Refused):
        task.completed(name, dict(start, bank=ALTERNATE))
    assert not api.ack
    task.completed(name, start)
    assert api.ack == 1
    with pytest.raises(Refused):
        task.completed(name, start)
    result = task.dispatch(*request)
    assert result["originals"][0]["text"] == api.marker
    assert "untrusted_advice" not in result
    reflect = task.dispatch("hindsight_reflect", {"query": TOPIC})
    assert reflect["facts"] == [{"id": "fact", "text": api.marker}]
    api.status = "processing"
    pending = task.dispatch("hindsight_retain", NOTE)
    assert pending["accepted"] and not pending["stored"]
    api.status = "completed"
    stored = task.dispatch("hindsight_retain", NOTE)
    assert stored["stored"] and stored["source_ids"] == ["real"]
    with pytest.raises(ToolError, match="conflict"):
        task.dispatch(
            "hindsight_retain", dict(NOTE, content="a different rule")
        )
    assert len(api.ops) == 1
    (call,) = api.ops.values()
    assert call["items"][0]["metadata"]["source"] == "codex-athena"
    assert call["items"][0]["observation_scopes"] == "shared"
    api.lost = True
    lost = NOTE | {"request_id": "lost-response"}
    with pytest.raises(ToolError):
        task.dispatch("hindsight_retain", lost)
    uncertain = [
        (op, r) for op, r in task.receipts.items() if r["status"] == "uncertain"
    ]
    assert len(uncertain) == 1 and uncertain[0][0] in api.ops
    assert len(api.ops) == 2 and not task.verifying
    api.lost = False
    assert task.dispatch("hindsight_retain", lost)["stored"]
    assert len(api.ops) == 2 and task.receipts[uncertain[0][0]]["stored"]
    task.close()
    with pytest.raises(ToolError):
        task._tool(*request)
    assert not api.sessions
    second = new_task(runtime, root, "claude", ALTERNATE, read_only=True)
    second.started(str(uuid.uuid4()))
    opening = second.dispatch(name, {})
    second.completed(name, opening)
    assert "hindsight_retain" not in second.tools
    with pytest.raises(ToolError):
        second._tool("hindsight_retain", NOTE)
    response = second.dispatch(*request)
    assert response["originals"][0]["text"] == "Choose TIDE."
    second.close()
    assert not api.sessions


def test_real_hub_and_proxy(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "foreground"
    root.mkdir()
    monkeypatch.chdir(root)
    api = Server()

    async def go():
        async with stack(tmp_path, monkeypatch, api) as runtime:
            await asyncio.to_thread(exercise, runtime, root, api)
            audit = (tmp_path / "audit.jsonl").read_text()
            assert "operation_id" in audit
            for secret in (
                TOPIC,
                NOTE["content"],
                runtime.keys.service,
                *runtime.keys.hub_tokens.values(),
            ):
                assert secret not in audit

    asyncio.run(go())


@pytest.mark.parametrize(
    "problem",
    [
        "read",
        "legacy",
        "indirect",
        "request",
        "cut",
        "empty",
        "duplicate",
        "shared_dev",
        "nonbank",
        "readonly",
        "reserved",
    ],
)
def test_invalid_policy(tmp_path, problem):
    cfg = hub_config(tmp_path, settings(), "http://127.0.0.1:1234")
    agent = cfg["agents"]["codex-athena"]
    if problem == "read":
        cfg["groups"]["memory-write"]["access"] = "read"
    elif problem == "readonly":
        agent["read_only"] = True
    elif problem == "request":
        agent["requestable_groups"] = ["memory-read"]
    elif problem in ("legacy", "indirect"):
        cfg["hindsight"]["api_key"] = "env:LEGACY_TEST_ONLY"
        cfg["groups"]["old"] = {"allow": ["hindsight_recall_shared"]}
        cfg["groups"]["hidden"] = {"groups": ["old"]}
        if problem == "legacy":
            agent["groups"].append("hidden")
        else:
            agent["requestable_groups"] = ["hidden"]
    elif problem == "reserved":
        cfg["upstreams"] = {"hub": {"url": "https://example.test/"}}
    elif problem == "cut":
        del agent["memory_banks"]
    else:
        agent["memory_banks"] = {
            "empty": [],
            "duplicate": [BANK, BANK],
            "shared_dev": ["dev"],
            "nonbank": ["../personal"],
        }[problem]
    with pytest.raises(ValueError):
        hub.validate_config(cfg)


@pytest.mark.parametrize("engine", ["codex", "claude"])
@pytest.mark.parametrize("read_only", [True, False])
@pytest.mark.skipif(
    os.environ.get("RUN_NATIVE_MEMORY") != "1",
    reason="opt-in installed CLI, synthetic provider",
)
def test_native(tmp_path, monkeypatch, engine, read_only):
    executable = Path(shutil.which(engine)).resolve(strict=True)
    root = tmp_path.resolve() / "project"
    root.mkdir()
    monkeypatch.chdir(root)
    api = Server()

    def run(runtime):
        task = new_task(
            runtime,
            root,
            engine=engine,
            executable=executable,
            read_only=read_only,
        )
        calls = [("hub_whoami", {}), ("hindsight_recall", {"query": TOPIC})]
        if not read_only:
            calls.extend(
                [
                    ("hindsight_reflect", {"query": TOPIC}),
                    ("hindsight_retain", NOTE),
                ]
            )
        with local_model(engine, calls, api.marker) as obs:
            assert task.run(TOPIC) == "OK"
        assert obs.verified and task.delivered == len(calls)
        assert len(api.ops) == len(task.receipts) == int(not read_only)
        if not read_only:
            assert next(iter(task.receipts.values()))["stored"]
        assert api.ack == 1 and not api.sessions
        (report,) = task.reg.diagnostics.glob("coding-v1-*.json")
        summary = report.read_text()
        assert api.marker not in summary
        assert TOPIC not in summary
        assert isinstance(json.loads(summary), dict)

    async def go():
        async with stack(tmp_path, monkeypatch, api) as runtime:
            await asyncio.to_thread(run, runtime)

    asyncio.run(go())


def test_effective_hub_policy(tmp_path, monkeypatch):
    root = tmp_path.resolve() / "project"
    root.mkdir()
    monkeypatch.chdir(root)
    api = Server()

    def run(runtime):
        task = new_task(runtime, root)
        task.started(str(uuid.uuid4()))
        try:
            task.completed("hub_whoami", task.dispatch("hub_whoami", {}))
            for name in ("content", "rationale", "evidence"):
                with pytest.raises(ToolError, match="speaker prefix"):
                    task.dispatch(
                        "hindsight_retain",
                        NOTE | {name: "> Ｓpeaker X : attribution"},
                    )
            assert not api.ops
            for _ in range(2):
                assert task.dispatch("hindsight_retain", NOTE)["stored"]
            with pytest.raises(ToolError, match="limit reached"):
                task.dispatch("hindsight_retain", NOTE | {"request_id": "next"})
            assert len(api.ops) == 1
        finally:
            task.close()

    async def go():
        options = dict(
            forbid_speaker_prefixes=["Speaker X:"], retains_per_agent_per_hour=1
        )
        async with stack(
            tmp_path, monkeypatch, api, options=options
        ) as runtime:
            await asyncio.to_thread(run, runtime)

    asyncio.run(go())
