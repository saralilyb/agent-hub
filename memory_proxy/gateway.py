"""One fresh foreground task, one bound memory bank, two narrow grants."""

import hmac
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field, replace

from . import banks, notes
from .guards import (
    TOKEN,
    Binding,
    Refused,
    brief,
    checked,
    excerpt,
    fields,
    require,
    sha,
)

SETTINGS = dict(
    document=False,
    thoughts=True,
    drop_saved_turns=False,
    index_tool_output=False,
    observation_scopes="shared",
)
TOOLS = {"whoami", "recall", "reflect", "retain"}


@dataclass
class Launch:
    bound: Binding
    sid: str
    grant: str
    session_token: str
    expires: int
    lock: threading.Lock = field(default_factory=threading.Lock)
    confirmed: bool = False
    revoked: bool = False
    topic_hash: str = ""
    focuses: set = field(default_factory=set)
    issued: int = 0
    ack: int = 0
    live_until: float = 0

    @property
    def path(self):
        return f"/v1/default/banks/{self.bound.bank}/sessions/{self.sid}"


class SessionBackend:
    """Shared Hindsight operations. Callers supply their own authorization."""

    def _check(self, launch):
        require(not launch.revoked and self.clock() < launch.expires)

    def _cleanup(self, sid, bank):
        path = f"/v1/default/banks/{bank}/sessions/{sid}"
        status, data = self.upstream("GET", path, None)
        expected = self.ledger.uncertain(sid)
        if expected and (
            status == 404
            or (status == 200 and data["message_count"] < expected)
        ):
            # A timed-out POST may still commit. Keep its tombstone pending
            # until the row reflects it or an operator resolves the ambiguity.
            return False
        if status == 200:
            require(
                data["session_id"] == sid
                and data["settings"]["document"] is False
                and data["saved_turn_count"] == 0,
                409,
            )
            # Never delete a document, or a session with saving enabled.
            status, _ = self.upstream("DELETE", path, None)
            require(status in (200, 204, 404), 502)
            status, _ = self.upstream("GET", path, None)
        require(status == 404, 502)
        self.ledger.deleted(sid)
        return True

    def _caller(self, launch):
        bank = launch.bound.bank

        def call(method, suffix, payload=None, *, before_send=None):
            self._check(launch)
            path = f"/v1/default/banks/{bank}/{suffix}"
            if isinstance(self.upstream, banks.Pinned):
                status, data = self.upstream(
                    method, path, payload, before_send=before_send
                )
            else:
                if before_send is not None:
                    before_send()
                status, data = self.upstream(method, path, payload)
            self._check(launch)
            if status in (404, 409):
                raise Refused(status)
            require(200 <= status < 300 and isinstance(data, dict), 502)
            require(data.get("bank_id", bank) == bank, 502)
            return data

        return call

    def _before_note(self, launch):
        self._check(launch)

    def _retain(self, launch, args, limit):
        call = self._caller(launch)

        def submit(body, claim):
            def commit():
                self._before_note(launch)
                claim()

            return call("POST", "memories", body, before_send=commit)

        return notes.retain(
            call,
            self.ledger,
            launch.bound,
            args,
            int(self.clock()),
            limit,
            submit=submit,
        )

    def _advice(self, launch, data):
        call = self._caller(launch)
        response = call("POST", f"sessions/{launch.sid}", {})
        data["checking"] = bool(response["checking"])
        for expected, note in enumerate(response["thoughts"], launch.ack + 1):
            seq = note["seq"]
            require(type(seq) is int and seq == expected, 502)
            # 1.4 returns a cumulative stream. Never let a missing source
            # strand subsequent verified advice. Re-deliver only the same
            # outstanding sequence until a matching receipt arrives.
            if launch.issued > launch.ack and seq < launch.issued:
                data["withheld"] = True
                continue
            if launch.issued > launch.ack and seq > launch.issued:
                return
            try:
                original = notes.citation(call, note.get("source"))
                if not original or self.ledger.corrections(
                    launch.bound.bank, sha(original["document_id"])
                ):
                    data["withheld"] = True
                    continue
                advice = excerpt(note["text"])
            except Refused as exc:
                if exc.status != 422:
                    raise
                data["withheld"] = True
                continue
            data.setdefault("originals", []).append(original)
            data["untrusted_advice"] = {
                "seq": seq,
                "advice": advice,
                "cited": True,
            }
            launch.issued = seq
            return

    def _append(self, launch, message, expected):
        self.ledger.mark_sent(launch.sid, expected)
        self._caller(launch)(
            "POST",
            f"sessions/{launch.sid}",
            {
                "messages": [message],
                "session": SETTINGS,
            },
        )
        self.ledger.confirmed(launch.sid)

    def _focus(self, launch, args):
        # The only mid-task context comes from an authorized, narrow query.
        # Never echo results, note payloads or raw client tool events.
        topic = notes.check_query(args)
        if (
            sha(topic) == launch.topic_hash
            or sha(topic) in launch.focuses
            or len(launch.focuses) >= 8
        ):
            return
        expected = len(launch.focuses) + 2
        self._append(
            launch,
            {
                "id": f"lookup-{expected}",
                "role": "assistant",
                "content": "Checking the applicable decision for: " + topic,
            },
            expected,
        )
        launch.focuses.add(sha(topic))


class Gateway(SessionBackend):
    def __init__(self, config, ledger, upstream, clock=time.time):
        fields(config, "service_sha256", "issuers", "retains_per_hour")
        self.service = checked(config["service_sha256"], TOKEN)
        self.limit = config["retains_per_hour"]
        require(type(self.limit) is int and 1 <= self.limit <= 1000)
        require(isinstance(config["issuers"], dict) and config["issuers"])
        self.issuers = {
            checked(k, TOKEN): Binding.parse(v)
            for k, v in config["issuers"].items()
        }
        require(self.service not in self.issuers)
        self.ledger = ledger
        self.upstream = upstream
        self.clock = clock
        self.lock = threading.Lock()
        self.grants = {}
        self.sessions = {}

    def _open(self, credential, body):
        fields(body, "thread", "read_only", "live")
        require(type(body["read_only"]) is bool)
        require(type(body["live"]) is bool)
        bound = self.issuers.get(credential)
        require(bound and self.clock() < bound.expires)
        if body["read_only"]:
            bound = replace(bound, write=False)
        if not body["live"]:
            bound = replace(bound, live=False)
        require(bound.live == body["live"])
        thread = body["thread"]
        try:
            require(
                isinstance(thread, str)
                and str(uuid.UUID(thread)) == thread
                and uuid.UUID(thread).version in (4, 7),
                400,
            )
        except ValueError:
            raise Refused(400) from None
        expires = min(int(self.clock()) + 4 * 3600, bound.expires)
        launch = Launch(
            bound,
            "am-" + secrets.token_hex(16),
            secrets.token_hex(32),
            secrets.token_hex(32),
            expires,
        )
        with self.lock:
            require(len(self.grants) < 256, 429)
            self.ledger.open(launch.sid, sha(thread), bound.bank, expires)
            self.grants[launch.grant] = launch
            self.sessions[sha(launch.session_token)] = launch
        return dict(
            bound.public(),
            session_id=launch.sid,
            grant=launch.grant,
            session_token=launch.session_token,
            expires=expires,
        )

    def _revoke(self, launch):
        # Signal first. A pending call must not release a response to a
        # client that's interrupted the turn.
        with self.lock:
            launch.revoked = True
            self.grants.pop(launch.grant, None)
            self.sessions.pop(sha(launch.session_token), None)
            self.ledger.revoke(launch.sid)

    def sweep(self, *, restore=False):
        """Before serving, on idle deadlines and after a quarantined restore."""
        with self.lock:
            expired = [
                g for g in self.grants.values() if g.expires <= self.clock()
            ]
            require(not restore or not self.grants)
        for launch in expired:
            self._revoke(launch)
            with launch.lock:
                pass  # Wait for outstanding calls before verifying deletion.
        pending = self.ledger.pending(int(self.clock()), restore=restore)
        outstanding = 0
        for sid, bank in pending:
            try:
                if not self._cleanup(sid, bank):
                    outstanding += 1
            except Exception:
                outstanding += 1
        return {"checked": len(pending), "pending": outstanding}

    def handle(self, token, path, body):
        """Do not expose the privileged upstream interface to clients."""
        credential = sha(checked(token, TOKEN))
        if path == "/memory/open":
            return self._open(credential, body)
        if hmac.compare_digest(credential, self.service):
            action = path.removeprefix("/memory/")
            require(path.startswith("/memory/") and action in TOOLS)
            names = ("principal", "grant", "banks", "args")
            if action == "retain":
                fields(body, *names, "limit")
                require(
                    type(body["limit"]) is int and 1 <= body["limit"] <= 1000,
                    400,
                )
            else:
                fields(body, *names)
            grant = checked(body["grant"], TOKEN)
            with self.lock:
                launch = self.grants.get(grant)
            require(
                launch
                and launch.bound.principal == body["principal"]
                and isinstance(body["banks"], list)
                and launch.bound.bank in body["banks"]
            )
            with launch.lock:
                self._check(launch)
                limit = min(self.limit, body.get("limit", self.limit))
                data = self._tool(launch, action, body["args"], limit)
                self._check(launch)
                return data

        with self.lock:
            launch = self.sessions.get(credential)
        require(launch)
        if path == "/memory/close":
            fields(body)
            self._revoke(launch)
            with launch.lock:
                if launch.topic_hash:
                    if not self._cleanup(launch.sid, launch.bound.bank):
                        return {"closed": True, "cleanup": "pending"}
            return {"closed": True}

        require(path == launch.path and launch.bound.live and launch.confirmed)
        with launch.lock:
            self._check(launch)
            data = self._session(launch, body)
            self._check(launch)
            return data

    def _tool(self, launch, action, args, limit):
        b = launch.bound
        call = self._caller(launch)
        if action == "whoami":
            fields(args)
            launch.confirmed = True
            data = b.public()
        else:
            require(launch.confirmed)
            if action == "retain":
                data = self._retain(launch, args, limit)
            else:
                if action == "recall" and launch.topic_hash:
                    self._focus(launch, args)
                data = notes.query(call, action, args)
                notes.revisions(call, self.ledger, b.bank, data)
        # Only release a suggestion on a Hub read. The Hub checks the current
        # principal and policy again after the upstream work has finished.
        if launch.topic_hash and action in ("whoami", "recall"):
            self._advice(launch, data)
        if action == "whoami":
            launch.live_until = self.clock() + 10
        return dict(data, principal=b.principal, bank=b.bank)

    def _session(self, launch, body):
        """One fresh authorization per event. No arbitrary roles or options."""
        require(self.clock() < launch.live_until)
        launch.live_until = 0
        call = self._caller(launch)
        suffix = f"sessions/{launch.sid}"
        if "ack" in body:
            fields(body, "ack")
            ack = body["ack"]
            require(
                type(ack) is int
                and 0 < ack == launch.issued
                and ack >= launch.ack
            )
            if ack > launch.ack:
                call("POST", suffix, {"acked_thought": ack})
                launch.ack = ack
            return {"acked": ack}
        fields(body, "topic")
        topic = brief(body["topic"])
        if launch.topic_hash:
            require(launch.topic_hash == sha(topic), 409)
            require(not self.ledger.uncertain(launch.sid), 409)
            return {"received": True}
        launch.topic_hash = sha(topic)
        self._append(
            launch, {"id": "task", "role": "user", "content": topic}, 1
        )
        return {"received": True}
