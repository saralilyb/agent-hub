"""Join native events and MCP calls without trusting a model-supplied ID."""

import threading
import time
from dataclasses import dataclass, field

from memory_proxy.guards import TOKEN, Refused, checked, digest, require

from .protocol import TOOLS, call_id, encode, uid, validate
from .workspaces import Directory

ENGINES = ("codex", "claude", "antigravity")


class Rejected(Refused):
    """Local diagnostic only. Neither the reason nor the request goes out."""

    def __init__(self, reason, status=403):
        super().__init__(status)
        self.reason = reason


def check(condition, reason):
    if not condition:
        raise Rejected(reason)


@dataclass
class Ticket:
    method: str
    fingerprint: str
    expires: float
    spent: bool = False
    result: str = ""
    seq: int = 0
    session: str = ""
    posted: bool = False
    sources: bool = False
    poll_after: float = 0
    poll_until: float = 0
    step: int = -1
    directory: object = None

    def matches(self, req):
        return (
            self.spent
            and self.result
            and self.method == req["tool"]
            and self.fingerprint == req["fingerprint"]
            and self.result == req["receipt"]
        )


@dataclass(frozen=True)
class Authorization:
    """A local recheck and the original upper bound on a forwarded call."""

    check: object
    expires: float
    verify_workspace: object

    def __call__(self):
        return self.check()


@dataclass
class Context:
    peer: tuple
    workspace: object
    idle: float
    session: object = None
    watch: object = None
    turn: str = ""
    opening: bool = False
    prompted: bool = False
    recalled: bool = False
    sourced: bool = False
    tickets: dict = field(default_factory=dict)
    seen: set = field(default_factory=set)
    io: object = field(default_factory=threading.Lock)
    probing: object = field(default_factory=threading.Lock)
    directory: object = None

    def stop(self):
        self.turn = ""
        self.opening = self.recalled = self.sourced = False
        self.watch = None
        self.tickets.clear()


class Broker:
    def __init__(self, registry, backend, writes, alive=None, probe=None):
        self.registry = registry
        self.backend = backend
        self.probe = probe or backend
        self.clock = backend.clock
        self.writes = frozenset(writes)
        self.alive = alive
        require(self.writes <= {"codex", "claude"})
        self.lock = threading.Lock()
        self.active = {}
        self.draining = {}
        with self.backend.ledger.transaction() as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS native_thread("
                "identity TEXT PRIMARY KEY, workspace TEXT NOT NULL)"
            )

    def _remove(self, key):
        ctx = self.active.pop(key, None)
        if ctx:
            ctx.stop()
            self._retire(ctx)

    def _retire(self, ctx):
        ctx.watch = None
        if ctx.session:
            self.backend.close(ctx.session)
            if ctx.io.locked() or ctx.probing.locked():
                self.draining[ctx.session.sid] = (ctx.io, ctx.probing)
            ctx.session = None

    def maintain(self, *, filter_pending=None):
        with self.lock:
            now = self.clock()
            for key, ctx in list(self.active.items()):
                if self.alive and not self.alive(ctx.peer):
                    self._remove(key)
                elif ctx.idle <= now:
                    # Preserve an observed, still-live client identity for
                    # its next prompt. Drop all current-turn authorizations.
                    ctx.stop()
                    self._retire(ctx)
                elif ctx.session and ctx.session.expires <= now:
                    self._retire(ctx)
            self.draining = {
                k: locks
                for k, locks in self.draining.items()
                if any(lock.locked() for lock in locks)
            }
            pending = self.backend.ledger.pending(int(now))
            ready = [p for p in pending if p[0] not in self.draining]
        if filter_pending:
            ready = filter_pending(ready)
        return self.backend.sweep(ready)

    def _start(self, key, peer, space, source, now, cwd):
        # Unknown resumes and every explicit fork stay off. Persist hashes
        # only, so a restart cannot silently change a thread's audience.
        fingerprint = digest(space.record())
        require(source in ("startup", "resume"))
        ctx = Context(peer, space, now + 4 * 3600)
        if (
            peer[0] == "codex"
            and space.bank == "project-unfiled"
            and not space.origin
        ):
            ctx.directory = Directory.observe(cwd)
        with self.backend.ledger.transaction() as db:
            if source == "startup":
                added = db.execute(
                    "INSERT OR IGNORE INTO native_thread VALUES (?,?)",
                    (key, fingerprint),
                )
                require(added.rowcount == 1)
            else:
                existing = db.execute(
                    "SELECT workspace FROM native_thread WHERE identity=?",
                    (key,),
                ).fetchone()
                require(existing == (fingerprint,))
        self._remove(key)
        if len(self.active) >= 512:
            for old, prior in list(self.active.items()):
                if prior.idle <= now:
                    self._remove(old)
        require(len(self.active) < 512)
        self.active[key] = ctx
        return {"registered": True}

    def _bound_context(self, key, peer):
        ctx = self.active.get(key)
        check(ctx, "no_session")
        check(ctx.peer == peer, "wrong_peer")
        return ctx

    @staticmethod
    def _pending(ctx, token):
        ticket = ctx.tickets.get(call_id(token))
        check(ticket, "no_ticket")
        check(not ticket.spent, "used_ticket")
        return ticket

    def _witness(self, peer, key, req):
        # Reject duplicates before touching the established conversation.
        require(peer[0] == "codex" and req["event"] == "call")
        with self.lock:
            ctx = self._bound_context(key, peer)
            check(ctx.directory, "workspace")
            check(ctx.turn, "closed_turn")
            check(ctx.turn == uid(req["turn"]), "wrong_turn")
            ticket = self._pending(ctx, req["call"])
            check(ticket.directory == ctx.directory, "workspace")
        check(ctx.directory.matches(req["cwd"]), "workspace")
        return ctx, ticket

    def _ticket(self, ctx, engine, req, now):
        method = req["tool"]
        require(method in TOOLS)
        token = req["call"]
        if engine == "antigravity":
            require(token is None)
            # Antigravity's MCP metadata omits the call ID. Never guess
            # which of two simultaneous requests to attribute to it.
            pending = [
                k
                for k, t in ctx.tickets.items()
                if not t.spent and t.expires > now
            ]
            require(len(pending) == 1)
            token = pending[0]
        ticket = self._pending(ctx, token)
        check(ticket.expires > now, "expired_ticket")
        ticket.spent = True
        check(
            ticket.method == method
            and ticket.fingerprint == digest(req["args"]),
            "ticket_mismatch",
        )
        return ticket

    def _observe(self, ctx, req, now):
        name = req["event"]
        if name == "UserPromptSubmit":
            turn = uid(req["turn"])
            ctx.stop()
            if ctx.peer[0] == "antigravity" and not ctx.seen:
                require(req.get("initial") is True)
            # A queued Claude prompt can share an ID with a private one.
            require(len(ctx.seen) < 10000)
            duplicate = turn in ctx.seen
            ctx.seen.add(turn)
            if req["blocked"] is not False or duplicate:
                return {"active": False}
            ctx.turn = turn
            ctx.opening = not ctx.prompted
            ctx.prompted = True
            return {"active": True, "opening": ctx.opening}
        if name == "Stop":
            ctx.stop()
            return {"active": False}
        token = call_id(req["call"])
        method = req["tool"]
        fingerprint = checked(req["fingerprint"], TOKEN)
        require(method in TOOLS)
        if name == "PreToolUse":
            check(len(ctx.tickets) < 256, "ticket_limit")
            if token in ctx.tickets:
                ctx.stop()
                raise Rejected("duplicate_ticket")
            ticket = Ticket(method, fingerprint, now + 90)
            if ctx.directory and req["cwd"] == ctx.directory.path:
                ticket.directory = Directory.observe(req["cwd"])
            ctx.tickets[token] = ticket
        else:
            require(name == "PostToolUse")
            ticket = ctx.tickets[token]
            require(not ticket.posted and ticket.matches(req))
            if ctx.peer[0] == "antigravity" and ctx.watch is ticket:
                step = req["step"]
                require(type(step) is int and step >= 0)
                ticket.step = step
            if ticket.seq:
                require(
                    ctx.session
                    and ticket.session == ctx.session.sid
                    and ticket.seq == ctx.session.issued
                    and ticket.expires > now
                )
                ctx.session.delivered = ticket.seq
            ticket.posted = True
            receipt = {"ok": True}
            if ticket.seq:
                receipt["thought_confirmed"] = True
            if method == "hindsight_recall" and not ctx.recalled:
                ctx.recalled = True
                receipt["first_recall"] = True
                receipt["opening"] = ctx.opening
            if ticket.sources and not ctx.sourced:
                ctx.sourced = True
                receipt["first_sources"] = True
                receipt["opening"] = ctx.opening
            return receipt
        return {"ok": True}

    def _notice(self, key, ctx, req, space):
        """Return only readiness. Never deliver or acknowledge via a hook."""
        with self.lock:
            require(self.active.get(key) is ctx and ctx.turn)
            ticket = ctx.watch
            if req["event"] == "Notice":
                require(ctx.peer[0] in ("codex", "claude"))
                require(ctx.turn == uid(req["turn"]))
                exact = ctx.tickets[call_id(req["call"])]
                require(
                    exact.matches(req) and exact.method == "hindsight_recall"
                )
                if exact is not ticket:
                    return {}
            else:
                require(ctx.peer[0] == "antigravity" and req["turn"] is None)
                if ticket and ticket.posted:
                    require(type(req["steps"]) is int)
                    require(0 <= ticket.step < req["steps"])
            if not ticket:
                return {}
            session = ctx.session
            turn = ctx.turn
            budget = 0.28 if ctx.peer[0] == "antigravity" else 3.5
            limit = time.monotonic() + budget

            def current():
                return (
                    self.active.get(key) is ctx
                    and ctx.watch is ticket
                    and ctx.session is session
                    and ctx.turn == turn
                    and time.monotonic() < limit
                    and self.clock()
                    < min(ticket.poll_until, ctx.idle, session.expires)
                )

            require(current() and session.sid == ticket.session)
            # Async and synchronous post-hooks race. Only the latter may
            # confirm receipt. Never delay a foreground call waiting for IO.
            if not ticket.posted or self.clock() < ticket.poll_after:
                return {"waiting": True}
            if ctx.io.locked() or not ctx.probing.acquire(blocking=False):
                return {"waiting": True}
            ticket.poll_after = self.clock() + 2.5
        try:
            space.verify()
            available, checking = self.probe.readiness(session, current)
            space.verify()
            with self.lock:
                require(current())
                if ctx.io.locked():
                    return {"waiting": True}
                if available or not checking:
                    ctx.watch = None
                return {
                    "available": available,
                    "waiting": checking and not available,
                }
        finally:
            ctx.probing.release()

    def handle(self, peer, req):
        deadline = time.monotonic() + 70
        engine, pid, birth = peer
        require(engine in ENGINES and pid > 1 and birth > 0)
        name = req["event"]
        key = digest([engine, uid(req["session"])])
        witnessed = proof = None
        cwd = req["cwd"]
        if isinstance(cwd, dict):
            witnessed, proof = self._witness(peer, key, req)
            cwd = witnessed.directory.path
        try:
            space = self.registry.lookup(cwd)
            if name in ("SessionStart", "UserPromptSubmit", "call"):
                space.verify()
        except Exception as error:
            with self.lock:
                ctx = self.active.get(key)
                if (
                    ctx
                    and ctx.peer == peer
                    and (
                        not witnessed
                        or (
                            witnessed is ctx
                            and ctx.tickets.get(req["call"]) is proof
                            and not proof.spent
                        )
                    )
                ):
                    self._remove(key)
            if isinstance(error, Refused):
                raise Rejected("workspace", error.status) from None
            raise
        with self.lock:
            now = self.clock()
            if name == "SessionStart":
                return self._start(key, peer, space, req["source"], now, cwd)
            ctx = self._bound_context(key, peer)
            if witnessed:
                check(ctx is witnessed, "no_session")
                check(ctx.tickets.get(req["call"]) is proof, "no_ticket")
            if name == "SessionEnd" or space != ctx.workspace:
                self._remove(key)
                check(name == "SessionEnd", "workspace")
                return {"closed": True}
            if ctx.idle <= now:
                ctx.stop()
                self._retire(ctx)
                check(name == "UserPromptSubmit", "closed_turn")
            if name not in ("Notice", "Pulse"):
                ctx.idle = now + 4 * 3600
            if name != "UserPromptSubmit":
                check(ctx.turn, "closed_turn")
                if engine != "antigravity" and not (
                    engine == "claude" and name == "call"
                ):
                    check(ctx.turn == uid(req["turn"]), "wrong_turn")
            if name not in ("call", "Notice", "Pulse"):
                return self._observe(ctx, req, now)
            turn = ctx.turn
            if name == "call":
                ticket = self._ticket(ctx, engine, req, now)
                expires = min(ticket.expires, now + 70)
                action = TOOLS[req["tool"]]
                if action == "retain":
                    check(engine in self.writes, "write_policy")

        if name != "call":
            return self._notice(key, ctx, req, space)

        def current():
            return (
                self.active.get(key) is ctx
                and ctx.turn == turn
                and self.clock() < min(ctx.idle, expires)
                and time.monotonic() < deadline
            )

        def authorized():
            if not current():
                return False
            try:
                if witnessed:
                    require(witnessed.directory.matches(req["cwd"]))
                # Named paths can also acquire an intervening Git root.
                require(self.registry.lookup(cwd) == space)
                if not space.origin:
                    space.verify()
            except Exception:
                return False
            return current()

        with ctx.io:
            # A slow earlier call can outlast a directory or Git change.
            check(authorized(), "interrupted")
            if space.origin:
                space.verify()
            with self.lock:
                check(current(), "interrupted")
                session = ctx.session
                if not session or session.expires <= self.clock():
                    self._retire(ctx)
                    session = ctx.session = self.backend.open(
                        engine, key, space.bank, engine in self.writes
                    )
                until = min(
                    expires,
                    session.expires,
                    ctx.idle,
                    self.clock() + deadline - time.monotonic(),
                )
            try:
                args = validate(session.bound, action, req["args"])
            except Refused as exc:
                raise Rejected("invalid_input", exc.status) from None
            try:
                output = self.backend.execute(
                    session,
                    action,
                    args,
                    Authorization(authorized, until, space.verify),
                )
            except Refused as exc:
                if not authorized():
                    raise Rejected("interrupted", exc.status) from None
                reason = {
                    409: "conflict",
                    429: "rate_limit",
                }.get(exc.status, "backend")
                raise Rejected(reason, exc.status) from None
            space.verify()
            check(authorized(), "interrupted")
            with self.lock:
                check(current() and session is ctx.session, "interrupted")
                ticket.result = digest(encode(output))
                ticket.sources = action == "recall" and bool(
                    output.get("originals")
                )
                ticket.session = session.sid
                ticket.seq = output.get("untrusted_advice", {}).get("seq", 0)
                if ticket.seq or output.get("checking") is False:
                    ctx.watch = None
                elif action == "recall" and output.get("checking") is True:
                    ticket.poll_after = self.clock() + 2
                    ticket.poll_until = min(ticket.expires, self.clock() + 45)
                    ctx.watch = ticket
                return output
