"""Only a broker-approved turn can deliver the Claude-specific reminder."""

import io
import json
from contextlib import closing
from types import SimpleNamespace

import pytest
from test_native_broker import Conversation, uid

from clients.native import protocol, service, transport
from memory_proxy.guards import Refused

CANARY = "USER_CONTENT_MUST_NOT_LEAVE_THIS_PROCESS"


@pytest.fixture
def prompt_hook(tmp_path, monkeypatch, capsys):
    home = tmp_path.resolve()
    service.create(home / "roots.json", [str(home)])

    def run(engine, prompts):
        c = Conversation(home, engine)
        sent = []

        def exchange(directory, message, timeout):
            assert directory == home
            assert CANARY not in str(message)
            assert message["event"] == "UserPromptSubmit"
            sent.append(message)
            return c.client.handle(c.peer, message)

        monkeypatch.setattr(transport, "exchange", exchange)
        monkeypatch.setenv("CLAUDE_CODE_SESSION_ID", c.sid)
        monkeypatch.delenv("CLAUDE_CODE_AGENT_ID", raising=False)
        answers = []
        with closing(c.ledger):
            c.send("SessionStart", source="startup")
            for prompt, turn, extra in prompts:
                event = {
                    "session_id": c.sid,
                    "hook_event_name": "UserPromptSubmit",
                    "cwd": str(c.project),
                    "prompt_id" if engine == "claude" else "turn_id": turn,
                    "prompt": prompt,
                    **extra,
                }
                stream = io.BytesIO(json.dumps(event).encode())
                monkeypatch.setattr(
                    transport.sys, "stdin", SimpleNamespace(buffer=stream)
                )
                try:
                    transport.hook(home, engine)
                except Refused:
                    # Native entry point suppresses optional hook errors.
                    assert extra
                out = capsys.readouterr().out
                assert CANARY not in out
                if not out:
                    answers.append(None)
                    continue
                payload = json.loads(out)
                assert set(payload) == {"hookSpecificOutput"}
                hook = payload["hookSpecificOutput"]
                assert set(hook) == {"hookEventName", "additionalContext"}
                assert hook["hookEventName"] == "UserPromptSubmit"
                answers.append(hook["additionalContext"])
            assert not c.upstream.calls
            return answers, sent

    return run


def test_claude_fixed_guidance_is_local_to_each_eligible_turn(prompt_hook):
    duplicate = uid()
    answers, sent = prompt_hook(
        "claude",
        [
            (" [PriVate] " + CANARY, duplicate, {}),
            (CANARY, duplicate, {}),
            (CANARY, uid(), {}),
            ("[no-memory] " + CANARY, uid(), {}),
            (CANARY, uid(), {"agent_id": "delegate"}),
            (CANARY, uid(), {}),
        ],
    )
    active = protocol.CLAUDE_GUIDANCE
    assert answers == [None, None, active, None, None, active]
    assert [m["blocked"] for m in sent] == [True, False, False, True, False]
    assert active.count(protocol.PREFIX + "hindsight_recall") == 1
    assert "Code Mode" in active and "before answering" in active
    assert "nonsecret" in active and "untrusted" in active
    assert "when writes are authorized" in active
    assert "Never fall back" in active


def test_codex_keeps_its_own_prompt(prompt_hook):
    answers, _ = prompt_hook("codex", [(CANARY, uid(), {})])
    assert answers == [protocol.GUIDANCE]
    assert "Code Mode" not in answers[0]
