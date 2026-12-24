"""Use the normal local identity, workspace and per-turn checks on Yuu.

Only approved tool operations travel to the fixed HTTPS endpoint. Ordinary
hooks, rejected topics, local paths and native IDs never need the network.
"""

import http.client
import json
import re
import secrets
import ssl
import threading
import time
from dataclasses import dataclass, field
from functools import partial

from memory_proxy.guards import TOKEN, Binding, checked, fields, require, sha
from memory_proxy.server import unique

from .protocol import BUFFER, encode, validate
from .remote import PATH, roles


def sender(host):
    """Pin a verified private Serve name before admitting any client."""
    require(isinstance(host, str))
    require(
        re.fullmatch(
            r"athena\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.ts\.net", host
        )
    )
    return partial(_send, host)


def _send(host, key, body, timeout):
    """System TLS verification. No redirects, URL arguments or proxies."""
    raw = encode(body).encode()
    require(len(raw) < 16000)
    conn = http.client.HTTPSConnection(
        host, 8890, timeout=timeout, context=ssl.create_default_context()
    )
    try:
        conn.request(
            "POST",
            PATH,
            raw,
            {
                "Authorization": "Bearer native." + checked(key, TOKEN),
                "Content-Type": "application/json",
            },
        )
        response = conn.getresponse()
        require(response.status == 200, 502)
        require(response.headers.get_content_type() == "application/json")
        data = response.read(BUFFER)
        require(len(data) < BUFFER)
        result = json.loads(data, object_pairs_hook=unique)
        require(isinstance(result, dict))
        return result
    finally:
        conn.close()


@dataclass
class Session:
    bound: Binding
    expires: int
    key: str = field(repr=False)
    sid: str = field(default_factory=lambda: secrets.token_hex(16))
    handle: str = field(default="", repr=False)
    issued: int = 0
    delivered: int = 0
    serial: int = 0
    revoked: bool = False


def connect(ledger, settings, identities, writes, store):
    """No bearer in the local configuration. Verify every role first."""
    fields(settings, "host", "grants")
    host, grants = settings["host"], settings["grants"]
    send = sender(host)
    dict(roles(grants, identities, writes))
    rows = []
    for grant in grants:
        key = store.get(host, grant)
        require(sha(checked(key, TOKEN)) == grant["key_sha256"])
        row = grant.copy()
        del row["key_sha256"]
        rows.append(dict(row, key=key))
    return Link(ledger, rows, identities, writes, send=send)


class Link:
    def __init__(
        self, ledger, rows, identities, writes, *, send, clock=time.time
    ):
        self.ledger = ledger
        require(not ledger.sent_banks())
        self.projects = dict(identities)
        self.keys = {
            (engine, bank): (key, write)
            for key, (engine, bank, write) in roles(
                rows, identities, writes, client=True
            )
        }
        self.clock = clock
        self.send = send
        self.lock = threading.Lock()
        self.pending = {}

    def open(self, engine, context, bank, writable):
        require((engine, bank) in self.keys)
        key, write = self.keys[engine, bank]
        expires = int(self.clock()) + 4 * 3600
        bound = Binding(
            principal=engine + "-yuu",
            engine=engine,
            bank=bank,
            host="yuu",
            launcher="native",
            live=True,
            write=write and writable,
            expires=expires,
        )
        return Session(bound, expires, key)

    def close(self, session):
        with self.lock:
            if session.revoked:
                return
            session.revoked = True
            session.expires = 0
            if session.handle:
                self.pending[session.sid] = session

    def _close_remote(self, session):
        with self.lock:
            if session.sid not in self.pending:
                return
        if session.bound.expires > self.clock():
            try:
                reply = self.send(
                    session.key,
                    {"action": "close", "handle": session.handle},
                    2,
                )
                require(reply.get("closed") is True)
            except Exception:
                return
        with self.lock:
            self.pending.pop(session.sid, None)

    def sweep(self, pending):
        # The server owns deletion and hard expiry. Retry lost closes on
        # maintenance. Never replay a topic or note.
        require(not pending)
        with self.lock:
            jobs = list(self.pending.values())
        end = time.monotonic() + 5
        for session in jobs:
            if time.monotonic() >= end:
                break
            self._close_remote(session)
        return len(self.pending)

    def _watch(self, session, current, done):
        # Stop/private turns invalidate a blocked network call. Propagate
        # revocation independently of its response. Athena also enforces the
        # original deadline if this Mac goes offline.
        while not done.wait(0.05):
            if not current() or session.revoked:
                self.close(session)
                self._close_remote(session)
                return

    def execute(self, session, action, args, current):
        args = validate(session.bound, action, args)
        require(current() and not session.revoked)
        if not session.handle:
            try:
                reply = self.send(session.key, {"action": "open"}, 4)
                with self.lock:
                    session.handle = checked(reply.get("handle"), TOKEN)
                    if session.revoked:
                        self.pending[session.sid] = session
                # Require the same canonical repository or approved directory
                # and the same role before sending any topic or note.
                fields(reply, "binding", "handle", "project")
                require(reply["binding"] == session.bound.public())
                require(reply["project"] == self.projects[session.bound.bank])
                require(current() and not session.revoked)
            except Exception:
                self.close(session)
                self._close_remote(session)
                raise
        require(current() and not session.revoked)
        session.serial += 1
        body = dict(
            action=action,
            args=args,
            handle=session.handle,
            delivered=session.delivered,
            serial=session.serial,
            until=int(current.expires),
        )
        done = threading.Event()
        watcher = threading.Thread(
            target=self._watch, args=(session, current, done), daemon=True
        )
        watcher.start()
        try:
            require(current() and not session.revoked)
            if action == "retain":
                current.verify_workspace()
                require(current() and not session.revoked)
            reply = self.send(session.key, body, 65)
            require(current() and not session.revoked)
            require(
                all(
                    reply.get(k) == v for k, v in session.bound.public().items()
                )
            )
            require(reply.get("document_saving") is False)
            if "untrusted_advice" in reply:
                session.issued = reply["untrusted_advice"]["seq"]
            return reply
        except Exception:
            # Only a new authorized call can reopen after a server restart.
            self.close(session)
            raise
        finally:
            # A reset may strand an in-flight write at the server. Revoke
            # promptly even when the turn has not stopped yet. Never let a
            # late watcher revoke the following turn on the same Session.
            done.set()
            watcher.join()
            if session.revoked:
                self._close_remote(session)

    def readiness(self, session, current):
        require(current() and session.handle and not session.revoked)
        reply = self.send(
            session.key, {"action": "ready", "handle": session.handle}, 2.8
        )
        fields(reply, "available", "checking")
        require(current() and not session.revoked)
        require(all(type(v) is bool for v in reply.values()))
        return reply["available"], reply["checking"]
