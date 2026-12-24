"""Host-local UTC daily counts. No request bodies, IDs or free-form labels."""

import os
import sqlite3
import stat
import time
from contextlib import closing

from .protocol import TOOLS

DAYS = 14
CLIENTS = ("codex", "claude")
REASONS = (
    "no_session",
    "wrong_peer",
    "closed_turn",
    "wrong_turn",
    "workspace",
    "no_ticket",
    "used_ticket",
    "expired_ticket",
    "ticket_mismatch",
    "duplicate_ticket",
    "ticket_limit",
    "write_policy",
    "invalid_input",
    "interrupted",
    "conflict",
    "rate_limit",
    "backend",
    "other",
)
EVENTS = (
    "guidance_offered",
    "opening_guidance",
    "turn_recalled",
    "opening_recalled",
    "turn_with_sources",
    "opening_with_sources",
    "post_denied",
    *("pre_denied_" + reason for reason in REASONS),
    *("call_denied_" + reason for reason in REASONS),
    "ticket_issued",
    "attempt",
    "metadata_denied",
    "trigger_denied",
    "workspace_unavailable",
    "transport_error",
    "broker_negative",
    "broker_result",
    "receipt_confirmed",
    "active_session_read",
    "recall_with_sources",
    "retain_verified",
    "retain_unverified",
    "notice_ready",
    "thought_returned",
    "thought_confirmed",
)


def _file(home, create):
    path = home / "diagnostics.sqlite"
    for item in (home, path):
        if item == path and create:
            try:
                fd = os.open(item, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        st = item.lstat()
        if (
            st.st_uid != os.geteuid()
            or st.st_mode & 0o077
            or item.resolve() != item
            or (item == home and not stat.S_ISDIR(st.st_mode))
            or (
                item == path
                and (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1)
            )
        ):
            raise PermissionError("Unsafe diagnostics location")
    return path


def _connect(path, mode):
    url = path.as_uri() + "?mode=" + mode
    db = sqlite3.connect(url, uri=True, timeout=0.05)
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def count(home, engine, tool, *events):
    """Best effort. A failed count cannot reverse a successful write."""
    try:
        if engine not in CLIENTS or any(e not in EVENTS for e in events):
            return
        action = "prompt" if tool is None else TOOLS[tool]
        day = int(time.time() // 86400)
        with closing(_connect(_file(home, True), "rw")) as db, db:
            db.execute("PRAGMA journal_mode=MEMORY")
            db.execute(
                "CREATE TABLE IF NOT EXISTS usage ("
                "day INTEGER, client TEXT, action TEXT, event TEXT, n INTEGER,"
                "PRIMARY KEY(day,client,action,event)) WITHOUT ROWID"
            )
            db.execute("DELETE FROM usage WHERE day <= ?", (day - DAYS,))
            db.executemany(
                "INSERT INTO usage VALUES (?,?,?,?,1) "
                "ON CONFLICT(day,client,action,event) DO UPDATE SET n=n+1",
                [(day, engine, action, event) for event in events],
            )
    except Exception:
        pass


def rejected(home, engine, message, reason):
    """Count only failed tool stages from identified clients. No payloads."""
    try:
        tool = message.get("tool")
        if tool not in TOOLS:
            return
        stage = message.get("event")
        if stage == "PostToolUse":
            count(home, engine, tool, "post_denied")
        elif stage in ("PreToolUse", "call"):
            prefix = "pre_denied_" if stage == "PreToolUse" else "call_denied_"
            count(
                home,
                engine,
                tool,
                prefix + (reason if reason in REASONS else "other"),
            )
    except Exception:
        pass


def observe(home, engine, message, result):
    """Count only broker-accepted events. A notice is not a tool receipt."""
    try:
        name = message["event"]
        tool = message.get("tool")
        if name == "UserPromptSubmit" and result.get("active") is True:
            events = ["guidance_offered"]
            if result.get("opening") is True:
                events.append("opening_guidance")
            count(home, engine, None, *events)
        elif name == "PreToolUse":
            count(home, engine, tool, "ticket_issued")
        elif name == "PostToolUse":
            events = ["receipt_confirmed"]
            if result.get("first_recall") is True:
                events.append("turn_recalled")
                if result.get("opening") is True:
                    events.append("opening_recalled")
            if result.get("first_sources") is True:
                events.append("turn_with_sources")
                if result.get("opening") is True:
                    events.append("opening_with_sources")
            if result.get("thought_confirmed") is True:
                events.append("thought_confirmed")
            count(home, engine, tool, *events)
        elif name == "Notice" and result.get("available") is True:
            count(home, engine, tool, "notice_ready")
        elif name == "call":
            events = ["broker_result"]
            if tool == "hindsight_retain":
                events.append(
                    "retain_verified"
                    if result.get("stored") is True
                    else "retain_unverified"
                )
            elif result.get("session_active") is True:
                events.append("active_session_read")
            if tool == "hindsight_recall" and result.get("originals"):
                events.append("recall_with_sources")
            if result.get("untrusted_advice"):
                events.append("thought_returned")
            count(home, engine, tool, *events)
    except Exception:
        pass


def summary(home):
    """Read counters only. Never consult histories, credentials or receipts."""
    try:
        path = _file(home, False)
    except FileNotFoundError:
        return []
    day = int(time.time() // 86400)
    with closing(_connect(path, "ro")) as db:
        rows = db.execute(
            "SELECT date(day*86400,'unixepoch'),client,action,event,n "
            "FROM usage WHERE day>? AND day<=? ORDER BY 1,2,3,4",
            (day - DAYS, day),
        )
        return [
            dict(date=date, client=client, action=action, event=event, count=n)
            for date, client, action, event, n in rows
            if client in CLIENTS
            and (action == "prompt" or action in TOOLS.values())
            and event in EVENTS
            and type(n) is int
        ]
