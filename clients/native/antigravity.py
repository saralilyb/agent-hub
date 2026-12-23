"""Project only verified Antigravity hook and stdio fields.

The broker owns peer verification, a fresh SessionStart, the active turn and
the single matching pending tool call. No timestamp or prompt matching.
"""

from pathlib import Path
from uuid import UUID

from memory_proxy.guards import digest, fields, require

from .protocol import (
    GUIDANCE,
    NAME,
    NOTICE,
    TOOLS,
    call_id,
    clean_root,
    receipt,
    uid,
)

CONVERSATION = "antigravity.google/conversation_id"
ROOT = "antigravity.google/root_conversation_id"
ENV = "ANTIGRAVITY_CONVERSATION_ID"
WRAPPER = "call_mcp_tool"


def registration(command):
    """This top-level object merges into ~/.gemini/config/hooks.json."""
    handler = {"type": "command", "command": command, "timeout": 5}
    tool = {"matcher": "^call_mcp_tool$", "hooks": [handler]}
    return {
        NAME: {
            "SessionStart": [handler],
            "PreInvocation": [handler],
            "PreToolUse": [tool],
            "PostToolUse": [tool],
            "Stop": [handler],
        }
    }


def guidance(notice=False):
    """Only fixed text can be injected, even on a later invocation."""
    text = NOTICE if notice else GUIDANCE
    return {"injectSteps": [{"systemMessage": {"systemMessage": text}}]}


def _root(data):
    clean_root(data)
    require(
        not any(
            data.get(key)
            for key in (
                "agentId",
                "agentType",
                "parentConversationId",
                "parentSessionId",
                "isSubagent",
                "forkedFromConversationId",
            )
        )
    )


def _prompt(sid, data):
    index = data["invocationNum"]
    steps = data["initialNumSteps"]
    require(type(index) is int and index >= 0)
    require(type(steps) is int and steps > 0)
    # The native counter resets to zero on a new turn. This opaque local
    # deduplication key never incorporates the prompt or leaves the broker.
    turn = str(UUID(digest([sid, steps])[:32], version=4))
    raw = data.get("lastUserInput")
    blocked = (
        not isinstance(raw, str)
        or not raw.strip()
        or raw.lstrip().startswith(("<task-notification", "<system-"))
        or raw.strip().lower().startswith(("[no-memory]", "[private]"))
    )
    if index:
        # The step count advances on every invocation. It is an ordering
        # check against the matching post, never a new prompt identity.
        if blocked:
            return None
        return dict(event="Pulse", session=sid, turn=None, steps=steps)
    return dict(
        event="UserPromptSubmit",
        session=sid,
        turn=turn,
        blocked=blocked,
        initial=steps == 1,
    )


def event(data, env):
    """Return None for invocations and tools outside the memory lifecycle."""
    _root(data)
    sid = uid(data["conversationId"])
    require(data["rootConversationId"] == sid == env.get(ENV))
    cwd = data["cwd"]
    require(
        isinstance(cwd, str)
        and Path(cwd).is_absolute()
        and str(Path(cwd)) == cwd
        and ".." not in Path(cwd).parts
        and data["workspacePaths"] == [cwd]
    )
    name = data["hookEventName"]
    if name == "SessionStart":
        return dict(event=name, session=sid, source="startup")
    if name == "PreInvocation":
        return _prompt(sid, data)
    # No native turn reference exists here. Bind only within the current
    # session on the authenticated launcher. Stop also closes errored turns.
    result = dict(event=name, session=sid, turn=None)
    if name == "Stop":
        return result
    require(name in ("PreToolUse", "PostToolUse"))
    call = data["toolCall"]
    if call["name"] != WRAPPER:
        return None
    nested = call["args"]
    if nested.get("ServerName") != NAME:
        return None
    fields(nested, "ServerName", "ToolName", "Arguments")
    tool = nested["ToolName"]
    args = nested["Arguments"]
    require(tool in TOOLS and isinstance(args, dict))
    result.update(call=call_id(call["id"]), tool=tool, fingerprint=digest(args))
    if name == "PostToolUse":
        require(not data.get("error"))
        result["receipt"] = receipt(data["result"])
        step = data["stepIdx"]
        require(type(step) is int and step >= 0)
        result["step"] = step
    return result


def invocation(params, env):
    """Require one pending pre-hook with the same tool and argument digest."""
    meta = params["_meta"]
    _root(meta)
    sid = uid(meta[CONVERSATION])
    require(meta[ROOT] == sid)
    require(env.get(ENV, sid) == sid)
    name = params["name"]
    args = params.get("arguments", {})
    require(name in TOOLS and isinstance(args, dict))
    return dict(
        event="call", session=sid, turn=None, tool=name, call=None, args=args
    )
