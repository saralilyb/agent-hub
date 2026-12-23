"""Local synthetic providers for opt-in native CLI smoke tests.

Only for disposable, empty profiles and synthetic inputs. No production
login or traffic. The model follows a fixed MCP script and reports whether
an actual tool result returned to the next request.
"""

import json
import subprocess
import threading
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from clients.memory import engines
from memory_proxy.loopback import LocalHTTPServer


def _responses(model, i, call):
    if call:
        name, args = call
        item = {
            "type": "function_call", "id": f"fc_{i}", "call_id": f"call_{i}",
            "status": "completed", "namespace": "mcp__agent_hub", "name": name,
            "arguments": json.dumps(args),
        }
    else:
        item = {
            "type": "message", "role": "assistant", "id": f"msg_{i}",
            "status": "completed", "content": [
                {"type": "output_text", "text": "OK", "annotations": []},
            ],
        }
    response = {
        "id": f"resp_{i}", "object": "response", "created_at": 1,
        "model": model, "status": "completed", "output": [item],
        "usage": {"input_tokens": 10, "output_tokens": 4, "total_tokens": 14},
    }
    return [
        {"type": "response.created", "response":
         dict(response, status="in_progress", output=[])},
        {"type": "response.output_item.added", "output_index": 0,
         "item": dict(item, status="in_progress")},
        {"type": "response.output_item.done", "output_index": 0, "item": item},
        {"type": "response.completed", "response": response},
    ]


def _messages(model, i, call):
    if call:
        name, args = call
        block = {"type": "tool_use", "id": f"toolu_{i}",
                 "name": f"mcp__agent_hub__{name}", "input": {}}
        delta = {"type": "input_json_delta", "partial_json": json.dumps(args)}
        stop = "tool_use"
    else:
        block = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": "OK"}
        stop = "end_turn"
    message = {
        "id": f"msg_{i}", "type": "message", "role": "assistant", "content": [],
        "model": model, "stop_reason": None, "stop_sequence": None,
        "usage": {"input_tokens": 8, "cache_creation_input_tokens": 0,
                  "cache_read_input_tokens": 0, "output_tokens": 1},
    }
    return [
        {"type": "message_start", "message": message},
        {"type": "content_block_start", "index": 0, "content_block": block},
        {"type": "content_block_delta", "index": 0, "delta": delta},
        {"type": "content_block_stop", "index": 0},
        {"type": "message_delta", "delta": {"stop_reason": stop,
         "stop_sequence": None}, "usage": {"output_tokens": 5}},
        {"type": "message_stop"},
    ]


def _results(body):
    if "input" in body:
        return {item["call_id"]: item["output"] for item in body["input"]
                if item["type"] == "function_call_output"}
    return {item["tool_use_id"]: item["content"]
            for msg in body["messages"] if isinstance(msg["content"], list)
            for item in msg["content"] if item["type"] == "tool_result"}


@contextmanager
def local_model(engine, calls, marker):
    """Observe only script progress and marker presence in tool responses."""
    state = SimpleNamespace(verified=False, requests=0, results=0, marker=False)
    codex = engine == "codex"
    assert codex or engine == "claude"

    class Model(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            path = self.path.split("?")[0]
            if path != ("/v1/responses" if codex else "/v1/messages"):
                return self.send_error(404)
            length = int(self.headers["Content-Length"])
            body = json.loads(self.rfile.read(length))
            i = state.requests
            state.requests += 1
            if i:
                result = _results(body).get(f"call_{i}" if codex
                                            else f"toolu_{i}")
                if result is not None:
                    state.results += 1
                    state.marker |= marker in str(result)
            state.verified = (state.requests == len(calls) + 1
                              and state.results == len(calls)
                              and state.marker)
            events = (_responses if codex else _messages)(
                body["model"], i + 1, calls[i] if i < len(calls) else None,
            )
            data = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n"
                           for e in events).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    def child(argv, **kwargs):
        env = kwargs["env"]
        profile = Path(env["CODEX_HOME" if codex else "CLAUDE_CONFIG_DIR"])
        assert not any(profile.iterdir()), "Use an empty test profile"
        assert not any(Path(env["HOME"]).iterdir()), "Use an empty test HOME"
        env.update(HTTP_PROXY="http://127.0.0.1:1",
                   HTTPS_PROXY="http://127.0.0.1:1", NO_PROXY="127.0.0.1")
        if codex:
            argv[-1:-1] = [
                "-c", 'model_provider="fixture"', "-c", 'model="gpt-5.2"',
                "-c", 'model_providers.fixture={name="Fixture",'
                f'base_url="{url}/v1",wire_api="responses",'
                'supports_websockets=false,request_max_retries=0,'
                'stream_max_retries=0}',
            ]
        else:
            env.update(ANTHROPIC_BASE_URL=url, ANTHROPIC_API_KEY="fixture")
        return subprocess.Popen(argv, **kwargs)

    shim = SimpleNamespace(Popen=child, PIPE=subprocess.PIPE,
                           DEVNULL=subprocess.DEVNULL)
    with LocalHTTPServer(("127.0.0.1", 0), Model) as server:
        url = f"http://127.0.0.1:{server.server_port}"
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            with patch.object(engines, "subprocess", shim):
                yield state
        finally:
            server.shutdown()
            worker.join()
