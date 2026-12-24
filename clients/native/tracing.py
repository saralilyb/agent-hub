"""Opt-in OTLP traces of memory calls, independent of model traces."""

import os
import re
import secrets
import signal
import socket
import stat
import struct
import time
from contextlib import contextmanager, suppress

from .diagnostics import CLIENTS
from .protocol import TOOLS

_ACTIVE = "trace.v1"
_SLOT = re.compile(r"([0-9a-f]{1,16})-([0-9a-f]{1,3})-[0-9a-f]{6}")
_FRAME = struct.Struct("!BBBI")
_TOOLS = tuple(TOOLS)
_OUTCOMES = ("ok", "error")
_SECOND = 1_000_000_000
_MS = 1_000_000
_LIMIT = 256


def _clock():
    # macOS system Python 3.9's monotonic_ns() starts at a different
    # origin in each process. For the observer window use the kernel clock.
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def _check(path, *, endpoint=False):
    current = path.lstat()
    mode = current.st_mode
    if not (
        current.st_uid == os.geteuid()
        and not mode & 0o077
        and path.resolve() == path
        and (
            (stat.S_ISSOCK(mode) and current.st_nlink == 1)
            if endpoint
            else stat.S_ISDIR(mode)
        )
    ):
        raise PermissionError("Unsafe diagnostic path")


def emit(home, engine, tool, outcome, started_ns):
    """Optional nonblocking IPC. Never send an ID, text or a raw timestamp."""
    try:
        if type(started_ns) is not int:
            return
        stop = _clock()
        elapsed = time.monotonic_ns() - started_ns
        active = home / _ACTIVE
        _check(active)
        _check(home)
        with os.scandir(active) as entries:
            name = next(entries).name
            if next(entries, None) is not None:
                return
        match = _SLOT.fullmatch(name)
        if not match:
            return
        start, seconds = (int(value, 16) for value in match.groups())
        if not (
            1 <= seconds <= 300
            and start <= stop - elapsed <= stop < start + seconds * _SECOND
        ):
            return
        data = _FRAME.pack(
            CLIENTS.index(engine),
            _TOOLS.index(tool),
            _OUTCOMES.index(outcome) + 1,
            max(1, (elapsed + _MS - 1) // _MS),
        )
        path = active / name
        _check(path, endpoint=True)
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
            sender.setblocking(False)
            sender.sendto(data, str(path))
    except Exception:
        # The usual case is no observer. A full receive queue drops the sample.
        pass


def _remove(path, created):
    # A changed path belongs to someone else, even inside this account.
    with suppress(FileNotFoundError):
        if os.path.samestat(path.lstat(), created):
            if stat.S_ISSOCK(created.st_mode):
                path.unlink()
            else:
                path.rmdir()


@contextmanager
def _listen(home, seconds):
    _check(home)
    active = home / _ACTIVE
    active.mkdir(mode=0o700)
    created = active.lstat()
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as listener:
            start = _clock()
            path = active / f"{start:x}-{seconds:x}-{secrets.token_hex(3)}"
            # This command runs in its own single-threaded process.
            mask = os.umask(0o177)
            try:
                listener.bind(str(path))
            finally:
                os.umask(mask)
            bound = path.lstat()
            try:
                _check(path, endpoint=True)
                yield listener, start + seconds * _SECOND
            finally:
                _remove(path, bound)
    finally:
        _remove(active, created)


def _span(data, seconds):
    if len(data) != _FRAME.size:
        return None
    client, tool, status, ms = _FRAME.unpack(data)
    if (
        client >= len(CLIENTS)
        or tool >= len(_TOOLS)
        or status not in (1, 2)
        or not 1 <= ms <= seconds * 1000
    ):
        return None
    # No joins to provider, session or tool IDs. Round down the end time.
    end = time.time_ns() // _SECOND * _SECOND
    return {
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "project_memory." + TOOLS[_TOOLS[tool]],
        "kind": 1,
        "startTimeUnixNano": str(end - ms * _MS),
        "endTimeUnixNano": str(end),
        "attributes": [
            {"key": "client", "value": {"stringValue": CLIENTS[client]}}
        ],
        "status": {"code": status},
    }


def observe(home, seconds):
    """One bounded capture, on demand only. Clean up before emitting stdout."""
    if type(seconds) is not int or not 1 <= seconds <= 300:
        raise ValueError("Specify 1 to 300 whole seconds")
    spans = []
    done = False

    def stop(*_):
        nonlocal done
        done = True

    interrupt = signal.signal(signal.SIGINT, stop)
    terminate = signal.signal(signal.SIGTERM, stop)
    try:
        with _listen(home, seconds) as (listener, deadline):
            while not done and len(spans) < _LIMIT:
                remaining = deadline - _clock()
                if remaining <= 0:
                    break
                listener.settimeout(min(0.2, remaining / _SECOND))
                try:
                    data = listener.recv(_FRAME.size + 1)
                except socket.timeout:
                    continue
                if done or _clock() >= deadline:
                    break
                span = _span(data, seconds)
                if span:
                    spans.append(span)
    finally:
        signal.signal(signal.SIGINT, interrupt)
        signal.signal(signal.SIGTERM, terminate)
    if not spans:
        return {"resourceSpans": []}
    service = {
        "key": "service.name",
        "value": {"stringValue": "project-memory"},
    }
    resource = {"attributes": [service]}
    scope = {"name": "project_memory.native"}
    group = {"scope": scope, "spans": spans}
    return {"resourceSpans": [{"resource": resource, "scopeSpans": [group]}]}
