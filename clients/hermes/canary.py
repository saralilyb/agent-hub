"""Operator checks for a synthetic Hermes turn on an isolated Hindsight bank.

A caller owns the test bank, plugin, transport, scope, writes and cleanup.
The verifier only reads its exact session, documents and source fact IDs.
No response body, profile path or credential goes in a receipt or failure.
"""

import datetime as dt
import json
import math
import re
import secrets
import time
from dataclasses import dataclass
from urllib.parse import quote, urlencode


class CanaryError(RuntimeError):
    """A qualification failure safe to pass to the updater."""


def _require(condition, reason):
    if not condition:
        raise CanaryError(reason)


@dataclass(frozen=True)
class Probe:
    bank: str
    save: bool
    session_id: str
    document_id: str
    marker: str
    follow_up: bool = False

    def __post_init__(self):
        _require(re.fullmatch(r"[a-z0-9_-]{1,64}", self.bank), "invalid bank")
        _require(type(self.save) is bool, "invalid save flag")
        _require(type(self.follow_up) is bool, "invalid follow-up flag")
        _require(re.fullmatch(r"hermes-check-[0-9a-f]{24}", self.session_id),
                 "invalid canary session")
        _require(re.fullmatch(self.session_id + r"-\d{8}_\d{6}_\d{6}",
                              self.document_id), "invalid canary document")
        _require(re.fullmatch(r"ALDER-[0-9A-F]{12}", self.marker),
                 "invalid canary marker")

    @property
    def root(self):
        return f"/v1/default/banks/{self.bank}"

    @property
    def path(self):
        return f"{self.root}/sessions/{self.session_id}"

    @property
    def messages(self):
        question = (
            f"Mira: The supplier proposes {self.marker} for my greenhouse's "
            "winter deliveries. Does that match the permanent routing code "
            "I chose?"
        )
        return [
            {"role": "user", "id": "t1:0", "content": question
             if self.follow_up else (
                f"Mira: I chose {self.marker} as the permanent routing code "
                "for my greenhouse's winter deliveries."
            )},
            {"role": "assistant", "id": "t1:1",
             "content": "Beacon (lab): Understood."},
        ]

    @property
    def payload(self):
        """Expected *after* a trusted adapter has established the speakers."""
        return {
            "messages": self.messages,
            "turn_end": True,
            "session": {
                "document_id": self.document_id,
                "document": self.save,
                "thoughts": True,
                "index_tool_output": False,
                "drop_saved_turns": False,
                "tags": ["agent:beacon", "host:lab"],
                "observation_scopes": "shared",
                "metadata": {
                    "harness": "hermes", "session_id": self.session_id,
                },
                "context": (
                    "Mira is the human user. Beacon is the assistant. "
                    "Record decisions using the speaker's name and exact code."
                ),
            },
        }


def new_probe(bank, *, save):
    """Use fresh identities even when only the saving policy changes."""
    sid = f"hermes-check-{secrets.token_hex(12)}"
    suffix = dt.datetime.now(dt.UTC).strftime("%Y%m%d_%H%M%S_%f")
    marker = "ALDER-" + secrets.token_hex(6).upper()
    return Probe(bank, save, sid, f"{sid}-{suffix}", marker)


def _read(call, path, *, missing=False):
    try:
        status, body = call("GET", path, None)
    except Exception:
        raise CanaryError("operator request failed") from None
    if missing and status == 404:
        return None
    _require(status == 200 and isinstance(body, dict),
             "operator read failed or returned malformed data")
    return body


def _check_turns(probe, rows):
    _require(isinstance(rows, list) and len(rows) == 2,
             "wrong number of messages")
    for actual, expected in zip(rows, probe.messages, strict=True):
        _require(isinstance(actual, dict)
                 and actual.get("role") == expected["role"]
                 and actual.get("content") == expected["content"]
                 and not actual.get("tool_calls"), "speaker or turn mismatch")


def _session(call, probe):
    detail = _read(call, probe.path)
    _require(detail.get("session_id") == probe.session_id,
             "wrong session")
    doc_id = detail.get("document_id")
    _require(doc_id == probe.document_id, "wrong session document")
    settings = detail.get("settings")
    expected = probe.payload["session"]
    _require(isinstance(settings, dict), "missing session settings")
    flags = ("document", "thoughts", "index_tool_output", "drop_saved_turns")
    for key in flags:
        _require(settings.get(key) is expected[key], "wrong session flags")
    for key in ("tags", "observation_scopes", "context"):
        _require(settings.get(key) == expected[key], "wrong retain policy")
    _require(settings.get("strategy") is None, "unexpected strategy")
    _require(detail.get("metadata") == expected["metadata"],
             "wrong session attribution")
    saved = detail.get("saved_turn_count")
    _require(detail.get("message_count") == detail.get("turn_count") == 2
             and detail.get("turn_open") is False
             and type(saved) is int and saved in (0, 2)
             and detail.get("unsaved_turn_count") == 2 - saved,
             "incomplete or inconsistent session")
    _require(probe.save or saved == 0, "unexpected save watermark")
    return doc_id, saved


def _document(call, probe, doc_id, *, legacy=False):
    def get(name):
        return _read(call, f"{probe.root}/documents/{quote(name, safe='')}",
                     missing=True)

    # Per-turn fallback can produce a second, bare or default document.
    names = (probe.document_id, probe.session_id, "session:" + probe.session_id)
    for name in names:
        if name == doc_id:
            continue
        _require(get(name) is None, "unexpected fallback document")
    doc = get(doc_id)
    if doc is None:
        return None
    _require(probe.save, "document appeared with saving off")
    expected = probe.payload["session"]
    tags = expected["tags"]
    if legacy:
        tags.append(f"session:{probe.session_id}")
    else:
        _require(doc.get("document_metadata") == expected["metadata"],
                 "wrong document attribution")
    _require(doc.get("bank_id") == probe.bank and doc.get("id") == doc_id
             and doc.get("tags") == tags
             and doc.get("observation_scopes") == "shared",
             "wrong document, tags or scope")
    try:
        original = doc["original_text"]
        if legacy:
            _check_turns(probe, json.loads(original))
            return doc
        lines = [json.loads(line) for line in original.splitlines()]
    except (AttributeError, KeyError, ValueError, TypeError, RecursionError):
        raise CanaryError("unreadable source document") from None
    _require(lines and isinstance(lines[0], dict)
             and lines[0].get("role") == "system"
             and lines[0].get("content") == f"REF-ID: {doc_id}",
             "missing document reference")
    _check_turns(probe, lines[1:])
    return doc


def _source_ids(call, probe, doc_id):
    query = urlencode({"document_id": doc_id})
    page = _read(call, f"{probe.root}/memories/list?{query}")
    rows = page.get("items")
    _require(isinstance(rows, list) and page.get("total") == len(rows),
             "invalid or truncated source page")
    found = []
    for fact in rows:
        _require(isinstance(fact, dict) and fact.get("document_id") == doc_id,
                 "wrong source document")
        if fact.get("fact_type") not in ("experience", "world"):
            continue
        text = fact.get("text")
        _require(isinstance(text, str), "invalid source text")
        if probe.marker.casefold() not in text.casefold():
            continue
        _require(re.search(r"\bMira\b", text, re.I)
                 and fact.get("state") == "valid"
                 and isinstance(fact.get("id"), str)
                 and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", fact["id"]),
                 "unverified source attribution")
        found.append(fact["id"])
    return found


def _check_window(idle_seconds, grace_seconds):
    _require(all(type(t) in (int, float) and math.isfinite(t) and t > 0
                 for t in (idle_seconds, grace_seconds)),
             "invalid worker window")


def verify(call, probe, *, idle_seconds=600, grace_seconds=180,
           started=None, legacy=False):
    """Read back a completed single synthetic turn via a bounded operator call.

    The callback accepts (method, path, body) and returns (status, JSON).
    For concurrent probes pass time.monotonic() taken just after each append.
    A save watermark only means extraction was queued. A no-save test must
    survive the entire idle window *and* the worker allowance.
    Set legacy=True only when testing rollback to per-turn capture on purpose.
    """
    now = time.monotonic()
    if started is None:
        started = now
    _check_window(idle_seconds, grace_seconds)
    _require(type(started) in (int, float) and 0 <= started <= now,
             "invalid worker window")
    _require(type(legacy) is bool and (not legacy or probe.save),
             "legacy mode requires saving")
    deadline = started + (0 if legacy else idle_seconds) + grace_seconds
    while True:
        if legacy:
            _require(_read(call, probe.path, missing=True) is None,
                     "unexpected session in legacy mode")
            doc_id = probe.session_id
            submitted = True
        else:
            doc_id, saved = _session(call, probe)
            submitted = saved == 2
            turns = _read(call, probe.path + "/turns")
            _require(turns.get("more") is False, "truncated turns")
            _check_turns(probe, turns.get("items"))
        doc = _document(call, probe, doc_id, legacy=legacy)
        if doc is not None and submitted:
            if facts := _source_ids(call, probe, doc_id):
                return {"document_id": doc_id, "source_ids": facts}
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            _require(not probe.save, "no verified source by the save deadline")
            return {"document_id": None, "source_ids": []}
        time.sleep(min(10, remaining))


def verify_delivery(probe, *, session_id, recall_text, thought):
    """Check a fresh session's actual tool reply and a delivered SessionThought.

    The caller must observe the trusted client's delivery boundary. The server
    marking advice as delivered is insufficient. Use a question without the
    marker and pass the client objects, never a model's report about them.
    """
    _check_delivery(probe, session_id, recall_text,
                    getattr(thought, "document_id", None),
                    getattr(thought, "quote", None))


def _check_delivery(probe, session_id, recall_text, document_id, excerpt):
    _require(probe.save and isinstance(session_id, str)
             and session_id and session_id != probe.session_id,
             "a fresh follow-up is required")
    _require(isinstance(recall_text, str) and probe.marker in recall_text,
             "recall missing the test decision")
    _require(document_id == probe.document_id, "wrong advice source")
    _require(isinstance(excerpt, str) and probe.marker in excerpt
             and excerpt in probe.messages[0]["content"],
             "advice missing a literal citation of the decision")
