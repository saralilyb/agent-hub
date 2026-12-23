"""Optional Athena endpoint for authorized calls from Yuu's local broker.

No generic Hindsight proxy, caller-chosen bank or native transcript. Every
credential covers one engine and project. Each handle covers one Session.
Only credential hashes live on Athena. The existing ledger owns cleanup.
"""

import re
import secrets
import threading
import time
from dataclasses import dataclass, field

from memory_proxy import notes
from memory_proxy.guards import (
    BANK,
    TOKEN,
    brief,
    checked,
    digest,
    fields,
    require,
    sha,
)

from .broker import ENGINES
from .protocol import TOOLS, normalize
from .workspaces import DOTFILES, DOTFILES_YUU, project_origin

PATH = "/memory/native/v1"


def git_identity(origin):
    """Only the two independently verified transports share an alias."""
    return digest(["git", DOTFILES if origin == DOTFILES_YUU else origin])


def identity(space):
    return (
        git_identity(space.origin)
        if space.origin
        else digest(["directory", str(space.root)])
    )


def standalone(registry, rows):
    """Operator-only Git pins for projects without an Athena checkout."""
    require(isinstance(rows, list) and len(rows) <= 256)
    local = list(registry.entries.values())
    banks = {space.bank for space in local}
    identities = {git_identity(s.origin) for s in local if s.origin}
    result = {}
    for row in rows:
        fields(row, "bank", "origin")
        bank = checked(row["bank"], BANK)
        require(bank.startswith("project-") and bank not in banks)
        require(isinstance(row["origin"], str))
        value = git_identity(project_origin(row["origin"]))
        require(value not in identities)
        banks.add(bank)
        identities.add(value)
        result[bank] = value
    return result


def projects(registry, selection=None, *, extra=None):
    """Pair pinned canonical repositories. Only explicit directory records
    with matching absolute paths may cover non-Git evidence on both Macs.
    """
    selected = None
    if selection is not None:
        require(isinstance(selection, list) and 0 < len(selection) <= 256)
        selected = {checked(row["bank"], BANK) for row in selection}
    result = {}
    if extra:
        require(selected is not None)
        result.update({k: v for k, v in extra.items() if k in selected})
    for space in registry.entries.values():
        if selected is not None and space.bank not in selected:
            continue
        space.verify()
        value = identity(space)
        require(result.setdefault(space.bank, value) == value)
    # Two separately registered clones can name distinct local banks.
    # Pairing by origin alone must refuse that ambiguous mapping.
    require(len(result) == len(set(result.values())))
    require(selected is None or result.keys() == selected)
    return result


def roles(rows, identities, writes, *, client=False):
    """Allow only pinned projects, never personal, legacy or admin roles."""
    name = "key" if client else "key_sha256"
    require(isinstance(rows, list) and 0 < len(rows) <= 256)
    require(set(writes) <= {"codex", "claude"})
    seen, keys = set(), set()
    for row in rows:
        fields(row, name, "engine", "bank", "write", "project")
        engine, bank, write = row["engine"], row["bank"], row["write"]
        key = checked(row[name], TOKEN)
        require(engine in ENGINES and (engine, bank) not in seen)
        require(checked(bank, BANK).startswith("project-"))
        require(checked(row["project"], TOKEN) == identities.get(bank))
        require(key not in keys and type(write) is bool)
        require(not write or engine in writes)
        seen.add((engine, bank))
        keys.add(key)
        yield key, (engine, bank, write)


def validate(bound, action, args):
    """Reject malformed and sensitive topics on both sides of the link."""
    require(action in TOOLS.values())
    args = normalize(action, args)
    if action == "retain":
        require(bound.write)
        notes.make_note(bound, args)
        # Do not send credential-shaped strings in identifiers. The normal
        # project note IDs exceed the generic long-token limit.
        brief(args["request_id"])
        prior = args["supersedes"]
        if prior and not re.fullmatch(
            r"(?:project|hub)-note-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}",
            prior,
        ):
            brief(prior)
    elif action != "status":
        notes.check_query(args)
    return args


@dataclass
class Lease:
    credential: str
    session: object
    activate_by: float
    io: object = field(default_factory=threading.Lock)
    probing: object = field(default_factory=threading.Lock)
    serial: int = 0


class Route:
    def __init__(self):
        self.lock = threading.Lock()
        self.grants = {}
        self.leases = {}
        self.excluded = set()

    def attach(self, backend, probe, rows, identities, writes):
        grants = dict(roles(rows, identities, writes))
        require(backend.host == probe.host == "yuu")
        require(not self.excluded.intersection(grants))
        with self.lock:
            require(not self.grants and not self.leases)
            self.backend, self.probe = backend, probe
            self.projects = dict(identities)
            self.grants = grants

    def detach(self):
        with self.lock:
            self.grants = {}
            for lease in self.leases.values():
                lease.session.revoked = True
            self.leases.clear()

    def cleanup(self, pending):
        # Ledger.pending() marks expired rows. Defer deletion while either
        # a remote call or a readiness check could still append or read.
        with self.lock:
            busy = set()
            for key, lease in list(self.leases.items()):
                session = lease.session
                now = self.backend.clock()
                if session.expires <= now or (
                    not lease.serial and lease.activate_by <= now
                ):
                    self.backend.close(session)
                if lease.io.locked() or lease.probing.locked():
                    busy.add(session.sid)
                elif session.revoked:
                    del self.leases[key]
            return [row for row in pending if row[0] not in busy]

    def _open(self, credential, body):
        fields(body, "action")
        require(len(self.leases) < 512, 429)
        require(
            sum(row.credential == credential for row in self.leases.values())
            < 32,
            429,
        )
        engine, bank, write = self.grants[credential]
        handle = secrets.token_hex(32)
        session = self.backend.open(engine, sha(handle), bank, write)
        self.leases[sha(handle)] = Lease(
            credential, session, self.backend.clock() + 15
        )
        return {
            "handle": handle,
            "binding": session.bound.public(),
            "project": self.projects[bank],
        }

    def handle(self, token, path, body):
        require(path == PATH and isinstance(body, dict), 400)
        credential = sha(checked(token, TOKEN))
        with self.lock:
            require(credential in self.grants, 401)
            action = body.get("action")
            if action == "open":
                return self._open(credential, body)
            handle = sha(checked(body.get("handle"), TOKEN))
            lease = self.leases.get(handle)
            if lease is None and action == "close":
                fields(body, "action", "handle")
                return {"closed": True}
            require(lease and lease.credential == credential)
            session = lease.session
            if action == "close":
                fields(body, "action", "handle")
                self.backend.close(session)
                return {"closed": True}
            backend = self.backend
            probe = self.probe
        # A readiness check uses a copy and a separate lock. A foreground
        # action supersedes it and never waits for the background probe.
        ready = action == "ready"
        lock = lease.probing if ready else lease.io
        require(lock.acquire(blocking=False), 409)
        try:
            require(lease.serial or backend.clock() < lease.activate_by)
            generation = lease.serial
            if ready:
                fields(body, "action", "handle")
                require(generation and not lease.io.locked())
                until = min(session.expires, backend.clock() + 2.5)
            else:
                fields(
                    body,
                    "action",
                    "handle",
                    "args",
                    "delivered",
                    "serial",
                    "until",
                )
                until = body["until"]
                require(type(until) is int and until <= backend.clock() + 75)
            deadline = time.monotonic() + (2.5 if ready else 64)

            def current():
                return (
                    not session.revoked
                    and backend.clock() < min(session.expires, until)
                    and time.monotonic() < deadline
                    and (
                        not ready
                        or (
                            lease.serial == generation and not lease.io.locked()
                        )
                    )
                )

            require(current())
            if ready:
                available, checking = probe.readiness(session, current)
                require(current())
                return {"available": available, "checking": checking}
            serial, delivered = body["serial"], body["delivered"]
            require(type(serial) is int and lease.serial < serial <= 10**9)
            require(type(delivered) is int and delivered >= 0)
            require(delivered in (session.delivered, session.issued))
            args = validate(session.bound, action, body["args"])
            lease.serial = serial
            session.delivered = delivered
            return backend.execute(session, action, args, current)
        finally:
            lock.release()
