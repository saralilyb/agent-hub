"""Opt-in Codex app-server + local scripted model. No user profile or login.

Pass only explicit reviewed hook definitions and an absolute stdio command.
A real bridge can contact its configured service. For that case supply the
reviewed_hashes from the exact approved hook subset. Never pass a whole
user config, provider credentials, or private test prompts here.
"""

import json
import os
import queue
import re
import shutil
import subprocess
import tempfile
import threading
from collections import Counter
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace

from native_memory_fixture import _responses

from memory_proxy.loopback import LocalHTTPServer


def _events(model, i, call, server, nested):
    events = _responses(model, i, call)
    if not call:
        return events
    name, args = call
    namespace = "mcp__" + server
    item = events[2]["item"]
    if nested:
        tool = json.dumps(namespace + "__" + name)
        code = f"text(await tools[{tool}]({json.dumps(args)}))"
        item.pop("namespace")
        item.pop("arguments")
        item.update(type="custom_tool_call", name="exec", input=code)
    else:
        item["namespace"] = namespace
    return events


class _Model(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        # No prompt, response, or exception bodies in diagnostic output.
        try:
            if self.path.split("?")[0] != "/v1/responses":
                return self.send_error(404)
            body = json.loads(
                self.rfile.read(int(self.headers["Content-Length"]))
            )
            state = self.server.script
            obs = state.obs
            index = obs.requests
            obs.requests += 1
            if index:
                for item in body["input"]:
                    if (
                        item.get("type")
                        in {
                            "function_call_output",
                            "custom_tool_call_output",
                        }
                        and item.get("call_id")
                        == f"call_{state.offset + index}"
                    ):
                        obs.results += 1
                        obs.marker |= state.marker in str(item["output"])
                        break
            call = state.calls[index] if index < len(state.calls) else None
            data = _events(
                body["model"],
                state.offset + index + 1,
                call,
                state.server,
                state.nested,
            )
            raw = "".join(
                f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in data
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
        except Exception:
            self.send_error(500)


class _App:
    def __init__(self, binary, cwd, env, model, server, nested):
        self.cwd = cwd
        self.binary = binary
        self.env = env
        self.model = model
        self.server = server
        self.nested = nested
        self.offset = self.seq = 0
        self.proc = None

    def open(self):
        self.proc = subprocess.Popen(
            [self.binary, "app-server", "--listen", "stdio://"],
            cwd=self.cwd,
            env=self.env,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        self.messages = queue.Queue()

        def pump(stream, messages):
            try:
                for line in stream:
                    messages.put(json.loads(line))
            except (OSError, ValueError):
                pass
            finally:
                messages.put(None)

        self.worker = threading.Thread(
            target=pump, args=(self.proc.stdout, self.messages), daemon=True
        )
        self.worker.start()
        self.rpc(
            "initialize",
            {
                "clientInfo": {"name": "hook_fixture", "version": "1"},
                "capabilities": {"experimentalApi": True},
            },
        )
        self.send({"method": "initialized"})

    def close(self):
        if self.proc is None:
            return
        self.proc.stdin.close()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)
        self.worker.join(timeout=2)
        self.proc.stdout.close()
        self.proc = None

    def send(self, obj):
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()

    def receive(self):
        try:
            data = self.messages.get(timeout=90)
        except queue.Empty:
            raise RuntimeError("Codex app-server timed out") from None
        if data is None:
            raise RuntimeError("Codex app-server exited")
        if "method" in data and "id" in data:
            raise RuntimeError("Unexpected Codex approval or server request")
        return data

    def rpc(self, method, params):
        self.seq += 1
        self.send({"id": self.seq, "method": method, "params": params})
        while True:
            msg = self.receive()
            if msg.get("id") == self.seq:
                if "error" in msg:
                    raise RuntimeError(f"Codex failed {method}")
                return msg["result"]

    def hooks(self):
        reply = self.rpc("hooks/list", {"cwds": [str(self.cwd)]})
        (entry,) = reply["data"]
        if entry["errors"] or entry["warnings"]:
            raise RuntimeError("Codex reported an unclean hook configuration")
        return entry["hooks"]

    def start(self, cwd=None):
        return self.rpc("thread/start", {"cwd": str(cwd or self.cwd)})[
            "thread"
        ]["id"]

    def fork(self, thread, cwd=None):
        result = self.rpc(
            "thread/fork", {"threadId": thread, "cwd": str(cwd or self.cwd)}
        )
        return result["thread"]["id"]

    def resume(self, thread, cwd=None):
        self.close()
        self.open()
        result = self.rpc(
            "thread/resume", {"threadId": thread, "cwd": str(cwd or self.cwd)}
        )
        return result["thread"]["id"]

    def turn(self, thread, prompt, calls, marker, *, trigger=None):
        """Run a single sequential tool script, returning only safe metadata."""
        if not calls or not marker:
            raise ValueError("Expected test calls and a nonempty marker")
        obs = SimpleNamespace(
            requests=0, results=0, marker=False, verified=False, turn_id=None
        )
        self.model.script = SimpleNamespace(
            obs=obs,
            offset=self.offset,
            server=self.server,
            nested=self.nested,
            calls=calls,
            marker=marker,
        )
        try:
            result = self.rpc(
                "turn/start",
                {
                    "threadId": thread,
                    "input": [{"type": "text", "text": prompt}],
                    **({"turnTrigger": trigger} if trigger is not None else {}),
                },
            )
            obs.turn_id = result["turn"]["id"]
            while True:
                msg = self.receive()
                if msg.get("method") != "turn/completed":
                    continue
                params = msg["params"]
                if params["threadId"] != thread:
                    continue
                turn = params["turn"]
                obs.verified = (
                    turn["id"] == obs.turn_id
                    and turn["status"] == "completed"
                    and obs.requests == len(calls) + 1
                    and obs.results == len(calls)
                    and obs.marker
                )
                return obs
        finally:
            self.model.script = None
            self.offset += obs.requests


def _review(app, profile, hooks, reviewed_hashes):
    """Check exact fixture-owned command definitions in a fresh profile."""
    path = profile / "hooks.json"
    expected = Counter(
        (event[:1].lower() + event[1:], group.get("matcher"), h["command"])
        for event, groups in hooks.items()
        for group in groups
        for h in group["hooks"]
    )
    entries = app.hooks()
    actual = Counter(
        (h["eventName"], h["matcher"], h["command"]) for h in entries
    )
    if not expected or actual != expected:
        raise RuntimeError("Unexpected or missing hook definition")
    for h in entries:
        if not (
            h["source"] == "user"
            and h["sourcePath"] == str(path)
            and h["handlerType"] == "command"
            and h["enabled"]
            and h["trustStatus"] == "untrusted"
            and re.fullmatch(r"sha256:[0-9a-f]{64}", h["currentHash"])
        ):
            raise RuntimeError("Unexpected hook origin or state")
    hashes = Counter(h["currentHash"] for h in entries)
    if reviewed_hashes is not None and hashes != Counter(reviewed_hashes):
        raise RuntimeError("Reviewed hook hashes changed")
    app.close()
    with (profile / "config.toml").open("a") as f:
        for h in entries:
            print("[hooks.state." + json.dumps(h["key"]) + "]", file=f)
            print("trusted_hash=" + json.dumps(h["currentHash"]), file=f)
    app.open()
    approved = [
        (h["key"], h["currentHash"], h["trustStatus"]) for h in app.hooks()
    ]
    if approved != [(h["key"], h["currentHash"], "trusted") for h in entries]:
        raise RuntimeError("Temporary hook trust did not verify")


@contextmanager
def codex_app_server(
    tmp_path,
    *,
    hooks,
    command,
    server="agent_hub",
    cwd=None,
    nested=False,
    executable=None,
    reviewed_hashes=None,
):
    """Launch the installed app-server with a disposable config and HOME.

    hooks is an event -> matcher group list, or the full hooks.json object.
    command is an argv list for one test-owned stdio MCP endpoint.
    cwd may point at a real project only with explicit reviewed_hashes.
    The profile, SQLite log and rollouts are removed on context exit.
    """
    if os.environ.get("RUN_NATIVE_MEMORY") != "1":
        raise RuntimeError("Native tests require RUN_NATIVE_MEMORY=1")
    binary = Path(executable or shutil.which("codex")).resolve(strict=True)
    parent = Path(tmp_path).resolve(strict=True)
    if not re.fullmatch(r"[a-zA-Z0-9_]+", server):
        raise ValueError("Unsupported test server name")
    if not command or not Path(command[0]).is_absolute():
        raise ValueError("Use an absolute test stdio command")
    with (
        tempfile.TemporaryDirectory(dir=parent) as temp,
        LocalHTTPServer(("127.0.0.1", 0), _Model) as model,
    ):
        root = Path(temp)
        home = root / "home"
        profile = home / ".codex"
        profile.mkdir(mode=0o700, parents=True)
        if cwd is None:
            project = root / "project"
            project.mkdir()
        else:
            project = Path(cwd).resolve(strict=True)
        if not project.is_relative_to(parent) and reviewed_hashes is None:
            raise ValueError("External workspaces require reviewed hashes")
        env = {
            "HOME": str(home),
            "CODEX_HOME": str(profile),
            "TMPDIR": str(root),
            "PATH": "/usr/bin:/bin",
            "LANG": "en_US.UTF-8",
            "HTTP_PROXY": "http://127.0.0.1:1",
            "HTTPS_PROXY": "http://127.0.0.1:1",
            "NO_PROXY": "127.0.0.1",
            "DO_NOT_TRACK": "1",
        }
        hooks = hooks.get("hooks", hooks)
        (profile / "hooks.json").write_text(json.dumps({"hooks": hooks}))
        flag = "true" if nested else "false"
        (profile / "config.toml").write_text(f"""
model_provider = "fixture"
model = "gpt-5.2"
check_for_update_on_startup = false
project_doc_max_bytes = 0
web_search = "disabled"
approval_policy = "never"
sandbox_mode = "read-only"
[model_providers.fixture]
name = "Fixture"
base_url = "http://127.0.0.1:{model.server_port}/v1"
wire_api = "responses"
supports_websockets = false
request_max_retries = 0
stream_max_retries = 0
[projects.{json.dumps(str(project))}]
trust_level = "untrusted"
[features]
hooks = true
code_mode = {flag}
code_mode_only = {flag}
[mcp_servers.{server}]
command = {json.dumps(str(command[0]))}
args = {json.dumps(list(map(str, command[1:])))}
required = true
""")
        app = _App(binary, project, env, model, server, nested)
        worker = threading.Thread(target=model.serve_forever, daemon=True)
        worker.start()
        try:
            app.open()
            _review(app, profile, hooks, reviewed_hashes)
            yield app
        finally:
            try:
                app.close()
            finally:
                model.shutdown()
                worker.join()
