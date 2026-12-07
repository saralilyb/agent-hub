"""One-use signed decisions for in-memory tool requests."""

import asyncio
import hashlib
import json
import secrets
import time
from collections import deque
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp.exceptions import ToolError

MAX_CALL_BYTES = 65536
REQUEST_ACCESS_TOOL = "hub_request_access"


def canonical_json(value):
    return json.dumps(value, allow_nan=False, ensure_ascii=False,
                      sort_keys=True, separators=(",", ":")).encode()


def check_argument_size(arguments):
    try:
        size = len(canonical_json(arguments))
    except (TypeError, ValueError, RecursionError):
        raise ToolError("Invalid approval arguments") from None
    if size > MAX_CALL_BYTES:
        raise ToolError("approval request too large")


class DispatchAborted(Exception):
    """An approved call failed a pre-dispatch check before any write."""


def signed_fields(operation, *values):
    fields = ("agent-hub/pilot/v1/" + operation, *values)
    return b"".join(
        len(data).to_bytes(4, "big") + data
        for data in (value.encode("ascii") for value in fields)
    )


def decision_bytes(request_id, digest, decision):
    return signed_fields(decision, request_id, digest)


@dataclass
class Pending:
    call: bytes
    digest: str
    deadline: float
    agent: str
    tool: str
    created_at: float
    cancelled: bool = False


class ApprovalQueue:
    """All transitions execute on the serving event loop."""

    conditional = frozenset()

    def __init__(self, gated, public_key, dispatch, *, clock=time.time,
                 max_pending=16, max_pending_per_agent=4,
                 requests_per_agent_per_hour=30, deny_cooldown=300):
        self.gated = frozenset(gated)
        self.public_key = public_key
        self.dispatch = dispatch
        self.clock = clock
        self.max_pending = max_pending
        self.max_pending_per_agent = max_pending_per_agent
        self.requests_per_agent_per_hour = requests_per_agent_per_hour
        self.deny_cooldown = deny_cooldown
        self.pending = {}
        self.recent_requests = {}
        self.denied_until = {}
        self.running = set()
        self._dispatching = {}
        self.on_pending = None
        self.dispatch_access = None

    def requires(self, agent, tool):
        return tool in self.gated

    async def review(self, arguments):
        return None

    async def prepare(self, tool, arguments):
        """Return whether the call requires approval and its device review."""
        return True, await self.review(arguments)

    def expire(self, audit, *, now=None):
        if now is None:
            now = self.clock()
        for identifier, pending in list(self.pending.items()):
            if pending.deadline <= now:
                self.pending.pop(identifier)
                self.record(audit, identifier, pending, "expired")

    def check_cooldown(self, agent, now):
        if now < self.denied_until.get(agent, now):
            raise ToolError("Approval requests are in denial cooldown")

    def cancel(self, audit, agent=None):
        for pending in self._dispatching.values():
            if agent is None or pending.agent == agent:
                pending.cancelled = True
        cancelled = [(identifier, pending)
                     for identifier, pending in self.pending.items()
                     if agent is None or pending.agent == agent]
        for identifier, _ in cancelled:
            del self.pending[identifier]
        for identifier, pending in cancelled:
            self.record(audit, identifier, pending, "cancelled")

    @staticmethod
    def record(audit, identifier, pending, decision, **extra):
        audit.write(agent=pending.agent, tool=pending.tool,
                    method="approval", request_id=identifier,
                    call_sha256=pending.digest, decision=decision, **extra)

    def request(self, audit, agent, tool, arguments, *, review=None):
        now = self.clock()
        self.expire(audit, now=now)
        self.check_cooldown(agent, now)
        fields = {"agent": agent, "tool": tool, "arguments": arguments or {}}
        if review is not None:
            fields["review"] = review
        call = canonical_json(fields)
        if len(call) > MAX_CALL_BYTES:
            raise ToolError("approval request too large")
        digest = hashlib.sha256(call).hexdigest()
        for identifier, pending in self.pending.items():
            if pending.call == call:
                return identifier
        if len(self.pending) >= self.max_pending:
            raise ToolError("approval queue full")
        if sum(p.agent == agent for p in self.pending.values()
               ) >= self.max_pending_per_agent:
            raise ToolError("approval queue full for this agent")
        for owner, requests in list(self.recent_requests.items()):
            while requests and requests[0] <= now - 3600:
                requests.popleft()
            if not requests:
                del self.recent_requests[owner]
        requests = self.recent_requests.setdefault(agent, deque())
        if len(requests) >= self.requests_per_agent_per_hour:
            raise ToolError("Approval requests are over the hourly limit")
        identifier = secrets.token_hex(16)
        pending = Pending(call, digest, now + 900, agent, tool, now)
        self.pending[identifier] = pending
        requests.append(now)
        self.record(audit, identifier, pending, "pending")
        if self.on_pending is not None:
            self.on_pending(identifier, pending)
        return identifier

    async def decide(self, audit, allowed, identifier, digest, action, sig):
        if action not in ("approve", "deny") or self.public_key is None:
            raise ValueError("unavailable signer or action")
        self.public_key.verify(
            sig, decision_bytes(identifier, digest, action),
            ec.ECDSA(hashes.SHA256()),
        )
        return await self.consume_verified(
            audit, allowed, identifier, digest, action, "test",
        )

    async def consume_verified(self, audit, allowed, identifier, digest,
                               action, device):
        if action not in ("approve", "deny"):
            raise ValueError("unknown decision")
        self.expire(audit)
        pending = self.pending.get(identifier)
        if pending is None or pending.digest != digest:
            raise ValueError("request unavailable")
        call = json.loads(pending.call)
        del self.pending[identifier]
        if action == "deny":
            now = self.clock()
            self.denied_until = {
                agent: until for agent, until in self.denied_until.items()
                if now < until
            }
            self.denied_until[pending.agent] = now + self.deny_cooldown
            self.record(audit, identifier, pending, "denied", device=device)
            return "denied"
        if not allowed(call["agent"], call["tool"]):
            self.record(audit, identifier, pending, "unauthorized",
                        device=device)
            return "unauthorized"
        self.record(audit, identifier, pending, "approved", device=device)
        # Log the claim before performing I/O. A lost response is ambiguous.
        self.record(audit, identifier, pending, "dispatching")
        self._dispatching[identifier] = pending
        task = asyncio.create_task(self._execute(
            audit, identifier, pending, allowed, device,
        ))
        self.running.add(task)
        task.add_done_callback(self.running.discard)
        return await asyncio.shield(task)

    async def dispatch_approved(self, call, *, ensure_allowed=None):
        if ensure_allowed is not None:
            ensure_allowed()
        await self.dispatch(call["tool"], call["arguments"])

    async def _execute(self, audit, identifier, pending, allowed, device):
        def ensure_allowed():
            if pending.cancelled or not allowed(pending.agent, pending.tool):
                raise DispatchAborted("Approval is no longer authorized")

        start = time.monotonic()
        try:
            ensure_allowed()
            call = json.loads(pending.call)
            if pending.tool == REQUEST_ACCESS_TOOL:
                if self.dispatch_access is None:
                    raise DispatchAborted("Access grants are unavailable")
                self.dispatch_access(identifier, call, device)
            else:
                await self.dispatch_approved(
                    call, ensure_allowed=ensure_allowed,
                )
            outcome = "succeeded"
        except DispatchAborted:
            outcome = "aborted"
        except Exception:
            outcome = "unknown"
        finally:
            del self._dispatching[identifier]
        self.record(audit, identifier, pending, outcome,
                    ms=round((time.monotonic() - start) * 1000))
        return outcome
