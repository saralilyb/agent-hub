"""One-use signed decisions for the in-memory dummy mailbox pilot."""

import asyncio
import hashlib
import json
import secrets
import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastmcp.exceptions import ToolError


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


class ApprovalQueue:
    """All transitions execute on the serving event loop."""

    def __init__(self, gated, public_key, dispatch, *, clock=time.monotonic):
        self.gated = frozenset(gated)
        self.public_key = public_key
        self.dispatch = dispatch
        self.clock = clock
        self.pending = {}
        self.running = set()
        self.on_pending = None

    def requires(self, agent, tool):
        return tool in self.gated

    async def review(self, arguments):
        return None

    def expire(self, audit):
        now = self.clock()
        for identifier, pending in list(self.pending.items()):
            if pending.deadline <= now:
                self.pending.pop(identifier)
                self.record(audit, identifier, pending, "expired")

    @staticmethod
    def record(audit, identifier, pending, decision, **extra):
        call = json.loads(pending.call)
        audit.write(agent=call["agent"], tool=call["tool"],
                    method="approval", request_id=identifier,
                    call_sha256=pending.digest, decision=decision, **extra)

    def request(self, audit, agent, tool, arguments, *, review=None):
        self.expire(audit)
        fields = {"agent": agent, "tool": tool, "arguments": arguments or {}}
        if review is not None:
            fields["review"] = review
        call = json.dumps(
            fields,
            allow_nan=False, ensure_ascii=False, sort_keys=True,
            separators=(",", ":"),
        ).encode()
        if len(call) > 65536:
            raise ToolError("approval request too large")
        digest = hashlib.sha256(call).hexdigest()
        for identifier, pending in self.pending.items():
            if pending.call == call:
                return identifier
        if len(self.pending) >= 16:
            raise ToolError("approval queue full")
        identifier = secrets.token_hex(16)
        pending = Pending(call, digest, self.clock() + 900)
        self.pending[identifier] = pending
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
        if action == "deny" or not allowed(call["agent"], call["tool"]):
            self.record(audit, identifier, pending, "denied", device=device)
            return "denied"
        self.record(audit, identifier, pending, "approved", device=device)
        # Log the claim before performing I/O. A lost response is ambiguous.
        self.record(audit, identifier, pending, "dispatching")
        task = asyncio.create_task(self._execute(audit, identifier, pending))
        self.running.add(task)
        task.add_done_callback(self.running.discard)
        return await asyncio.shield(task)

    async def _execute(self, audit, identifier, pending):
        call = json.loads(pending.call)
        start = self.clock()
        try:
            await self.dispatch(call["tool"], call["arguments"])
            outcome = "succeeded"
        except Exception:
            outcome = "unknown"
        self.record(audit, identifier, pending, outcome,
                    ms=round((self.clock() - start) * 1000))
        return outcome
