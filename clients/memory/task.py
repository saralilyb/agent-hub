"""Keep Hindsight state bounded to one fresh foreground task."""

import threading
import time
from collections import Counter
from contextlib import nullcontext
from urllib.parse import urlsplit

from clients.telemetry import capture, save_summary
from memory_proxy.guards import TOKEN, brief, checked, digest, require
from memory_proxy.notes import operation

from . import broker, engines


def _post(url, path, credential, body):
    import http.client
    import json

    parts = urlsplit(url)
    cls = (
        http.client.HTTPConnection
        if parts.scheme == "http"
        else http.client.HTTPSConnection
    )
    client = cls(parts.hostname, parts.port, timeout=70)
    try:
        client.request(
            "POST",
            path,
            json.dumps(body).encode(),
            {
                "Content-Type": "application/json",
                "Authorization": f"Bearer {credential}",
            },
        )
        response = client.getresponse()
        require(response.status == 200)
        raw = response.read(65537)
        require(len(raw) <= 65536)
        return json.loads(raw)
    finally:
        client.close()


class Task:
    def __init__(
        self, registration, hub_token, issuer, topic, *, read_only, display=None
    ):
        self.reg = registration
        self.read_only = read_only
        self.diagnostics_failed = False
        self.display = display
        self.tips_failed = False
        self.withheld = False
        self.stopping = threading.Event()
        self.watcher = None
        self.receipts = {}
        self.verifying = {}
        self.topic = brief(topic)
        self.bearer = hub_token
        self.issuer = issuer
        self.launch = None
        self.active = threading.Event()
        self.lock = threading.RLock()
        self.pending = Counter()
        self.delivered = 0
        self.identified = False
        self.offered = 0
        self.poll_needed = False
        self.first = None
        self.ack = 0
        self.tools = broker.hub(registration.hub, hub_token)
        require(self.tools.keys() >= set(engines.TOOLS[:3]))
        if read_only:
            self.tools.pop("hindsight_retain", None)
        else:
            require("hindsight_retain" in self.tools)

    def _tool(self, name, args):
        self.reg.check_project()
        response = broker.hub(
            self.reg.hub, self.bearer, self.launch["grant"], (name, args)
        )
        self.reg.check_project()
        require(
            response.get("bank") == self.reg.bank
            and response.get("principal") == self.reg.principal
        )
        if "checking" in response:
            self.poll_needed = (
                response["checking"] is True or "untrusted_advice" in response
            )
        if response.get("withheld"):
            self.withheld = True
        return response

    def _post(self, path, body):
        return _post(
            self.reg.proxy,
            path,
            "session." + self.launch["session_token"],
            body,
        )

    def _session(self, data):
        self.reg.check_project()
        result = self._post(
            "/v1/default/banks/"
            + self.reg.bank
            + "/sessions/"
            + self.launch["session_id"],
            data,
        )
        self.reg.check_project()
        return result

    def started(self, thread):
        self.reg.check_project()
        require(self.launch is None)
        self.launch = _post(
            self.reg.proxy,
            "/memory/open",
            self.issuer,
            {
                "thread": thread,
                "read_only": self.read_only,
                "live": self.reg.live,
            },
        )
        for key in ("grant", "session_token"):
            checked(self.launch[key], TOKEN)
        expected = dict(
            host=self.reg.host,
            principal=self.reg.principal,
            engine=self.reg.engine,
            launcher="cli",
            bank=self.reg.bank,
            live=self.reg.live,
        )
        require(expected.items() <= self.launch.items())
        who = self._tool("hub_whoami", {})
        require(
            expected.items() <= who.items()
            and self.tools.keys() <= set(who["grants"])
        )
        if self.reg.live:
            require(self._session({"topic": self.topic}) == {"received": True})
        opening = self._tool(
            "hindsight_recall",
            {
                "query": self.topic,
                "max_tokens": 1024,
            },
        )
        self.first = {
            k: opening[k]
            for k in (
                "facts",
                "originals",
                "source_facts_truncated",
                "check_corrections",
                "conflicting_corrections",
            )
            if k in opening
        }
        if "untrusted_advice" in opening:
            # Retrieve pending hints and their quotes fresh at handoff.
            self.first["originals"] = opening["originals"][:-1]
        self.active.set()
        if self.reg.live and self.display is not None:
            self.watcher = threading.Thread(target=self._watch, daemon=True)
            self.watcher.start()

    def _watch(self):
        # The foreground terminal can still see late advice if the engine
        # does not request another lookup. Never create a fake user turn.
        try:
            while not self.stopping.wait(5):
                if not self.active.is_set():
                    return
                with self.lock:
                    if (
                        not self.active.is_set()
                        or not self.identified
                        or not self.poll_needed
                    ):
                        continue
                    result = self._tool("hub_whoami", {})
                    note = result.get("untrusted_advice")
                    if (
                        note
                        and note["seq"] > self.offered
                        and self.active.is_set()
                    ):
                        self.display(note, result["originals"][-1])
                        self.offered = note["seq"]
                        self._acknowledge(note["seq"])
        except Exception:
            self.tips_failed = True

    def _acknowledge(self, seq):
        require(self.active.is_set())
        require(self._session({"ack": seq}) == {"acked": seq})
        self.ack = seq

    def dispatch(self, name, args):
        require(self.active.wait(70))
        with self.lock:
            self.reg.check_project()
            require(self.active.is_set() and name in self.tools)
            if name == "hub_whoami":
                require(not args)
                data = self._tool(name, {})
                require(self.tools.keys() <= set(data["grants"]))
                data["grants"] = sorted(self.tools)
                if not self.identified:
                    data["opening"] = self.first
            else:
                require(self.identified)
                if name in ("hindsight_recall", "hindsight_reflect"):
                    brief(args["query"])
                elif name == "hindsight_retain":
                    for field in ("content", "rationale", "evidence"):
                        brief(args[field], 1200)
                    # A failed HTTP response is not a negative receipt.
                    op = operation(
                        self.reg.bank, self.reg.principal, args["request_id"]
                    )
                    self.receipts.setdefault(
                        op,
                        dict(status="uncertain", accepted=None, stored=False),
                    )
                data = self._tool(name, args)
                if name == "hindsight_retain":
                    self._record(args, data)
            if note := data.get("untrusted_advice"):
                if note["seq"] <= self.offered:
                    del data["untrusted_advice"]
                    data["originals"] = data["originals"][:-1]
                else:
                    self.offered = note["seq"]
            self.reg.check_project()
            require(self.active.is_set())
            self.pending[(name, digest(data))] += 1
            return data

    def completed(self, name, data):
        # Only a callback matching the full structured result we issued can
        # acknowledge delivery. No MCP argument can supply a sequence number.
        with self.lock:
            self.reg.check_project()
            key = name, digest(data)
            require(self.active.is_set() and self.pending[key] > 0)
            self.pending[key] -= 1
            self.delivered += 1
            if name == "hub_whoami":
                self.identified = True
            if note := data.get("untrusted_advice"):
                if note["seq"] > self.ack:
                    self._tool("hub_whoami", {})
                    self._acknowledge(note["seq"])

    def _record(self, args, data):
        op = data["operation_id"]
        require(
            op
            == operation(self.reg.bank, self.reg.principal, args["request_id"])
        )
        self.receipts[op] = data
        if (
            data["accepted"]
            and not data["stored"]
            and data["status"] in ("pending", "processing", "not_found")
        ):
            self.verifying[op] = args.copy()
        else:
            self.verifying.pop(op, None)

    def verify_notes(self, seconds=60):
        deadline = time.monotonic() + seconds
        while self.verifying and time.monotonic() < deadline:
            for args in list(self.verifying.values()):
                require(self.active.is_set())
                data = self._tool("hindsight_retain", args)
                self._record(args, data)
            if self.verifying:
                self.stopping.wait(2)

    def close(self):
        self.active.clear()
        self.stopping.set()
        if self.launch:
            require(self._post("/memory/close", {}) == {"closed": True})
        if self.watcher:
            self.watcher.join(timeout=2)

    def run(self, prompt):
        r = self.reg
        require(prompt == self.topic)
        r.verify()
        diagnostics = (
            capture(host=r.host, engine=r.engine, launcher="cli")
            if r.diagnostics
            else nullcontext()
        )
        traces = None
        try:
            with diagnostics as traces, broker.pipe(self) as (cmd, spawned):
                answer = engines.run(
                    r.engine,
                    r.executable,
                    r.root,
                    prompt,
                    cmd,
                    started=self.started,
                    completed=self.completed,
                    spawned=spawned,
                    env=r.environment(),
                    read_only=self.read_only,
                    trace_endpoint=traces.endpoint if traces else None,
                )
                require(self.active.is_set() and not +self.pending)
                require(self.identified)
                self.verify_notes()
                self.reg.check_project()
                return answer
        finally:
            self.close()
            if r.diagnostics and traces is not None:
                try:
                    save_summary(r.diagnostics, traces.report())
                except (OSError, ValueError):
                    self.diagnostics_failed = True
