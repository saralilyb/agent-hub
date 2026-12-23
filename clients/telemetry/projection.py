"""Reduce OTLP spans to counts and bounded numbers for a single launch."""

import hashlib
import re
import secrets
import threading
import time
from collections import Counter
from typing import NamedTuple

# One accounting span per logical operation. In particular, do not count
# Claude's parent "tool" and its execution or Codex's inner shell spans twice.
ENGINES = {
    "codex": {
        "session_task.turn": "turn",
        # Logical request above the websocket/HTTP fallback and warmup.
        "stream_request": "model",
        "dispatch_tool_call_with_state": "tool",
    },
    "claude": {
        "claude_code.interaction": "turn",
        "claude_code.llm_request": "model",
        "claude_code.tool.execution": "tool",
    },
}
LAUNCHERS = ("cli", "app-server", "t3", "desktop")
MAX_EDGES = 131072
MAX_BATCH = 4096
COUNTS = (
    "batches", "rejected", "received", "duplicates", "filtered", "last_seen",
    "turns", "turn_ms", "model_requests", "model_ms", "model_failed",
    "model_ok", "model_unknown", "tool_calls", "tool_ms", "tool_failed",
    "tool_ok", "tool_unknown", "retry_requests", "token_samples",
    "input_tokens", "output_tokens", "linked_models", "linked_tools",
)


def _identity(host, engine, launcher, version):
    if (not re.fullmatch("[a-z][a-z0-9-]{0,31}", host)
            or engine not in ENGINES or launcher not in LAUNCHERS
            or not re.fullmatch(r"(?:[0-9]{1,6}(?:\.[0-9]{1,6}){1,3})?",
                                version)):
        raise ValueError("Invalid coding diagnostics identity")
    return dict(host=host, engine=engine, launcher=launcher, version=version)


def validate_report(data):
    """Strict output schema, even for summaries obtained from another caller."""
    labels = ("host", "engine", "launcher", "version")
    if (type(data) is not dict or data.keys() != set(labels + COUNTS)
            or any(type(data[key]) is not str for key in labels)
            or any(type(data[key]) is not int or not 0 <= data[key] < 2**63
                   for key in COUNTS)):
        raise ValueError("Invalid coding diagnostics summary")
    _identity(*(data[k] for k in labels))


def _rows(value):
    if not isinstance(value, list) or not all(
        isinstance(item, dict) for item in value
    ):
        raise ValueError("Invalid OTLP array")
    return value


def _number(value, cap=2**63 - 1):
    if isinstance(value, str) and re.fullmatch("[0-9]{1,19}", value):
        value = int(value)
    if type(value) is not int or not 0 <= value <= cap:
        raise ValueError("Invalid OTLP integer")
    return value


def _identifier(value, size):
    if not re.fullmatch(f"[a-fA-F0-9]{{{size}}}", value) or not int(value, 16):
        raise ValueError("Invalid OTLP identifier")
    return bytes.fromhex(value)


class _Span(NamedTuple):
    parent: bytes | None
    operation: str | None
    duration_ms: int = 0
    outcome: str = "unknown"
    retry: bool = False
    tokens: tuple[int, int] | None = None


def _read_span(row, parent, engine):
    if not isinstance(row["name"], str):
        raise ValueError("Invalid OTLP name")
    operation = ENGINES[engine].get(row["name"])
    elapsed = (_number(row["endTimeUnixNano"])
               - _number(row["startTimeUnixNano"]))
    if elapsed < 0 or elapsed > 30 * 86400 * 10**9:
        raise ValueError("Invalid OTLP interval")
    if operation is None:
        return _Span(parent, None)
    prefix = "codex.turn.token_usage." if engine == "codex" else ""
    i, o = prefix + "input_tokens", prefix + "output_tokens"
    allowed = (i, o, "success", "attempt") if engine == "claude" else (i, o)
    attrs = {}
    for attr in _rows(row.get("attributes", [])):
        key, value = attr["key"], attr["value"]
        # Codex may repeat discarded fields such as thread.id.
        if key not in allowed:
            continue
        if (key in attrs
                or not isinstance(value, dict) or len(value) != 1):
            raise ValueError("Invalid OTLP attribute")
        attrs[key] = value
    status = row.get("status", {})
    if not isinstance(status, dict):
        raise ValueError("Invalid OTLP status")
    code = _number(status.get("code", 0), 2)
    outcome = ("unknown", "ok", "failed")[code]
    if engine == "claude" and "success" in attrs:
        ok = attrs["success"]["boolValue"]
        if type(ok) is not bool:
            raise ValueError("Invalid OTLP success")
        outcome = "ok" if ok and code != 2 else "failed"

    # Codex gives turn totals. Claude gives per-request usage. Add one
    # representation only, even if another layer repeats the same counts.
    tokens, retry = None, False
    if (engine, operation) in {("codex", "turn"), ("claude", "model")}:
        if i in attrs and o in attrs:
            tokens = (_number(attrs[i]["intValue"], 10**9),
                      _number(attrs[o]["intValue"], 10**9))
        if engine == "claude" and "attempt" in attrs:
            retry = _number(attrs["attempt"]["intValue"], 1000) > 1
    return _Span(parent, operation, elapsed // 10**6, outcome, retry, tokens)


class Projection:
    def __init__(self, host, engine, launcher, version):
        self._labels = _identity(host, engine, launcher, version)
        self._lock = threading.Lock()
        self._salt = secrets.token_bytes(32)
        self._spans = {}
        self._counts = Counter(dict.fromkeys(COUNTS, 0))
        self.endpoint = ""

    def _key(self, trace, span):
        return hashlib.blake2b(trace + _identifier(span, 16), key=self._salt,
                               digest_size=16).digest()

    def _project(self, data):
        if not isinstance(data, dict):
            raise ValueError("Invalid OTLP request")
        for resource in _rows(data["resourceSpans"]):
            for scope in _rows(resource["scopeSpans"]):
                for row in _rows(scope["spans"]):
                    trace = _identifier(row["traceId"], 32)
                    key = self._key(trace, row["spanId"])
                    parent = row.get("parentSpanId")
                    outer = None if parent in (None, "", "0" * 16) else (
                        self._key(trace, parent)
                    )
                    if key == outer:
                        raise ValueError("Invalid OTLP parent")
                    yield key, _read_span(row, outer, self._labels["engine"])

    def reject(self):
        with self._lock:
            self._counts["rejected"] += 1

    def ingest(self, data):
        """Validate and deduplicate the whole batch before updating counts."""
        with self._lock:
            incoming = {}
            received = 0
            for key, span in self._project(data):
                received += 1
                if received > MAX_BATCH:
                    raise ValueError("Oversize batch")
                existing = incoming.get(key, self._spans.get(key))
                if existing is None:
                    incoming[key] = span
                elif existing != span:
                    raise ValueError("Inconsistent span retry")
            if not received or len(self._spans) + len(incoming) > MAX_EDGES:
                raise ValueError("Empty or oversize trace")
            self._spans.update(incoming)
            counts = self._counts
            counts.update(batches=1, received=received,
                          duplicates=received - len(incoming))
            for s in incoming.values():
                kind = s.operation
                if kind is None:
                    counts["filtered"] += 1
                    continue
                counts["last_seen"] = int(time.time())
                counts[f"{kind}_ms"] += s.duration_ms
                if kind == "turn":
                    counts["turns"] += 1
                else:
                    metric = ("model_requests" if kind == "model"
                              else "tool_calls")
                    counts[metric] += 1
                    counts[f"{kind}_{s.outcome}"] += 1
                    counts["retry_requests"] += int(s.retry)
                if s.tokens:
                    counts["token_samples"] += 1
                    counts["input_tokens"] += s.tokens[0]
                    counts["output_tokens"] += s.tokens[1]

    def _linked(self, span):
        # Batches can arrive out of order. Only claim a link if the span's
        # actual parents lead to a known turn in the same trace.
        for _ in range(128):
            span = self._spans.get(span.parent)
            if span is None:
                return False
            if span.operation == "turn":
                return True
        return False

    def _links(self):
        if not self._spans:
            return
        linked = Counter(
            s.operation for s in self._spans.values()
            if s.operation in ("model", "tool") and self._linked(s)
        )
        self._counts["linked_models"] = linked["model"]
        self._counts["linked_tools"] = linked["tool"]

    def report(self):
        with self._lock:
            self._links()
            return self._labels | dict(self._counts)

    def finish(self):
        with self._lock:
            self._links()
            self._spans.clear()
            self._salt = b""
            self.endpoint = ""
