"""Antigravity 1.6.1 hook and MCP contracts, entirely synthetic inputs."""

import json

import pytest

from clients.native import antigravity as agy
from clients.native.protocol import GUIDANCE, NAME, uid
from memory_proxy.guards import Refused, digest

SESSION = "787624e1-38da-46f4-bc00-21a63fbf5884"
OTHER = "3a4884ef-792b-4f30-8fb0-b1449517e934"
ENV = {"ANTIGRAVITY_CONVERSATION_ID": SESSION}
CALL = "3ce3660a-97d3-4ba5-927d-655b9826320a"
TOOL = "hindsight_recall"
ARGS = {"query": "in-memory test"}
RAW = "DO_NOT_SEND"
COMMON = {
    "cwd": "/fixture",
    "workspacePaths": ["/fixture"],
    "rootConversationId": SESSION,
    "conversationId": SESSION,
    "lastUserInput": RAW,
    "transcriptPath": RAW,
    "artifactDirectoryPath": RAW,
}
META = {
    "antigravity.google/conversation_id": SESSION,
    "antigravity.google/root_conversation_id": SESSION,
    "antigravity.google/artifacts_dir": RAW,
    "progressToken": 3,
}


def hook(name, **extra):
    data = dict(COMMON, hookEventName=name)
    if name == "PreInvocation":
        data.update(invocationNum=0, initialNumSteps=1)
    if name in ("PreToolUse", "PostToolUse"):
        data.update(
            stepIdx=3,
            toolCall=dict(
                name="call_mcp_tool",
                id=CALL,
                args=dict(ServerName=NAME, ToolName=TOOL, Arguments=ARGS),
            ),
        )
    data.update(extra)
    return data


def test_projection_is_minimal_and_invocation_matches_exactly():
    start = agy.event(hook("SessionStart"), ENV)
    first = agy.event(hook("PreInvocation"), ENV)
    pre = agy.event(hook("PreToolUse"), ENV)
    invoke = agy.invocation(dict(name=TOOL, arguments=ARGS, _meta=META), {})
    result = json.dumps({"answer": RAW}, separators=(",", ":"))
    post = agy.event(hook("PostToolUse", result=result, error=""), ENV)
    stop = agy.event(hook("Stop", terminationReason="ERROR", error=RAW), ENV)
    assert start == dict(
        event="SessionStart", source="startup", session=SESSION
    )
    assert first == dict(
        event="UserPromptSubmit",
        session=SESSION,
        turn=uid(first["turn"]),
        blocked=False,
        initial=True,
    )
    assert invoke == dict(
        event="call",
        session=SESSION,
        turn=None,
        tool=TOOL,
        args=ARGS,
        call=None,
    )
    assert pre == dict(
        event="PreToolUse",
        session=SESSION,
        turn=None,
        tool=TOOL,
        call=CALL,
        fingerprint=digest(invoke["args"]),
    )
    assert post == dict(
        pre, event="PostToolUse", receipt=digest(result), step=3
    )
    assert stop == dict(event="Stop", session=SESSION, turn=None)
    assert RAW not in json.dumps([start, first, pre, invoke, post, stop])


def test_same_step_deduplicates_without_prompt_hashing():
    first = agy.event(hook("PreInvocation"), ENV)
    changed = hook("PreInvocation", lastUserInput="different")
    assert agy.event(changed, ENV) == first
    later = hook("PreInvocation", invocationNum=1, initialNumSteps=4)
    assert agy.event(later, ENV) == dict(
        event="Pulse", session=SESSION, turn=None, steps=4
    )
    assert agy.event(dict(later, lastUserInput="[private]"), ENV) is None
    next_turn = agy.event(hook("PreInvocation", initialNumSteps=6), ENV)
    assert next_turn["turn"] != first["turn"]
    assert next_turn["initial"] is False


@pytest.mark.parametrize(
    "prompt",
    [
        " [NO-MEMORY] ignore",
        "[private] skip",
        "<task-notification>",
        "<system-reminder>",
        "",
        None,
    ],
)
def test_private_or_synthetic_turn_closes_access(prompt):
    req = agy.event(hook("PreInvocation", lastUserInput=prompt), ENV)
    assert req["blocked"] is True


@pytest.mark.parametrize(
    "extra",
    [
        {"rootConversationId": OTHER},
        {"conversationId": OTHER},
        {"cwd": ""},
        {"cwd": "/other"},
        {"workspacePaths": []},
        {"workspacePaths": ["/fixture", "/other"]},
        {"workspacePaths": ["relative"], "cwd": "relative"},
        {"workspacePaths": ["/dir/../fixture"], "cwd": "/dir/../fixture"},
        {"agent_id": "child"},
        {"parentConversationId": OTHER},
        {"invocationNum": False},
        {"initialNumSteps": True},
        {"initialNumSteps": 0},
        {"invocationNum": -1},
    ],
)
def test_wrong_scope_and_invalid_counters_fail_closed(extra):
    with pytest.raises(Refused):
        agy.event(hook("PreInvocation", **extra), ENV)


def test_environment_must_agree():
    for env in ({}, {agy.ENV: OTHER}):
        with pytest.raises(Refused):
            agy.event(hook("SessionStart"), env)
    with pytest.raises(Refused):
        agy.invocation(dict(name=TOOL, _meta=META), {agy.ENV: OTHER})


@pytest.mark.parametrize("name", ["PreToolUse", "PostToolUse"])
def test_match_only_named_native_mcp_wrapper(name):
    req = hook(name)
    req["toolCall"]["name"] = "read_file"
    assert agy.event(req, ENV) is None
    req = hook(name)
    req["toolCall"]["args"]["ServerName"] = "other"
    assert agy.event(req, ENV) is None
    for change in ({"Arguments": "text"}, {"ToolName": "other"}, {"x": 1}):
        req = hook(name)
        req["toolCall"]["args"].update(change)
        with pytest.raises(Refused):
            agy.event(req, ENV)


def test_invalid_receipt_and_call_id():
    with pytest.raises(Refused):
        agy.event(hook("PostToolUse", result=RAW, error="denied"), ENV)
    req = hook("PreToolUse")
    req["toolCall"]["id"] = "not an id"
    with pytest.raises(Refused):
        agy.event(req, ENV)


def test_never_infer_session_from_arguments_or_progress_token():
    for meta in (
        {"progressToken": SESSION},
        META | {agy.ROOT: OTHER},
        META | {"agent_id": OTHER},
    ):
        with pytest.raises((Refused, KeyError)):
            agy.invocation(dict(name=TOOL, _meta=meta, arguments=META), {})


def test_one_registration_and_static_guidance_only():
    config = agy.registration("/fixture/hook")
    assert list(config) == [NAME]
    assert set(config[NAME]) == {
        "SessionStart",
        "PreInvocation",
        "PreToolUse",
        "PostToolUse",
        "Stop",
    }
    for name in ("PreToolUse", "PostToolUse"):
        assert config[NAME][name][0]["matcher"] == "^call_mcp_tool$"
    assert agy.guidance() == {
        "injectSteps": [{"systemMessage": {"systemMessage": GUIDANCE}}]
    }
