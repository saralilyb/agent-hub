"""Authenticate local Python hook/stdio clients by their signed macOS parent.

No arguments, process environments, or credentials are inspected. A trusted
same-user operator can run a signed agent with their own settings. This
distinguishes clients and sessions, not hostile code running as that user.
"""

import ctypes as c
import os
import re
import socket
import struct
import sys
from contextlib import ExitStack
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

# Darwin sys/un.h and sys/proc_info.h. BSD fields kept: pid, ppid, euid,
# ruid, start seconds, start microseconds. Both supported macOS ABIs use 136.
_SOL_LOCAL, _PEER_PID, _PEER_TOKEN = 0, 2, 6
_PROC_PIDTBSDINFO = 3
_BSD = struct.Struct("=12xIII4xI88xQQ")
_DESKTOP = Path(
    "/Applications/ChatGPT.app/Contents/Resources/codex-cli/"
    "CodexCLI.app/Contents/MacOS/codex"
)
_IDENTITIES = {
    "codex": ("codex", "2DC432GLL2"),
    "claude": ("com.anthropic.claude-code", "Q6L2SF6YDW"),
    "antigravity": ("cli", "EQHXZ8M8AV"),
}


def _require(condition):
    if not condition:
        raise PermissionError("Unverified local agent")


def _engine(image):
    if image == _DESKTOP:
        return "codex"
    home = Path.home()
    if image == home / ".local/bin/agy":
        return "antigravity"
    path = str(image.relative_to(home)) if image.is_relative_to(home) else ""
    if re.fullmatch(
        r"\.codex/packages/(standalone|app-server-daemon)/releases/"
        r"\d+\.\d+\.\d+[-.0-9A-Za-z]*-(aarch64|x86_64)-apple-darwin/bin/codex",
        path,
    ):
        return "codex"
    # The bundled CLI's interactive daemon copies the signed app bundle.
    if re.fullmatch(
        r"\.codex/packages/app-server-daemon/releases/local-[0-9a-f]{64}"
        r"-(aarch64|x86_64)-apple-darwin/CodexCLI\.app/Contents/MacOS/codex",
        path,
    ):
        return "codex"
    if re.fullmatch(
        r"\.local/share/claude/versions/(bundles/)?"
        r"\d+\.\d+\.\d+[-+@.0-9A-Za-z]*/claude\.app/Contents/MacOS/claude",
        path,
    ):
        return "claude"
    raise PermissionError("Unsupported local agent")


class _Token(c.Structure):
    _fields_ = [("opaque", c.c_uint32 * 8)]


class _Process(NamedTuple):
    pid: int
    parent: int
    start: int
    image: Path


def _bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, args
    return fn


class _Darwin:
    def __init__(self):
        proc = c.CDLL("/usr/lib/libproc.dylib")
        bsm = c.CDLL("/usr/lib/libbsm.dylib")
        prefix = "/System/Library/Frameworks/"
        cf = c.CDLL(prefix + "CoreFoundation.framework/CoreFoundation")
        sec = c.CDLL(prefix + "Security.framework/Security")
        i, u, p = c.c_int, c.c_uint32, c.c_void_p
        self.pid_info = _bind(proc, "proc_pidinfo", i, i, i, c.c_uint64, p, i)
        self.pid_path = _bind(proc, "proc_pidpath", i, i, p, u)
        self.token_path = _bind(proc, "proc_pidpath_audittoken", i, p, p, u)
        self.token_pid = _bind(bsm, "audit_token_to_pid", i, _Token)
        self.euid = _bind(bsm, "audit_token_to_euid", u, _Token)
        self.ruid = _bind(bsm, "audit_token_to_ruid", u, _Token)
        self.pid_key = p.in_dll(sec, "kSecGuestAttributePid")
        self.release = _bind(cf, "CFRelease", None, p)
        self.number = _bind(cf, "CFNumberCreate", p, p, c.c_long, p)
        self.string = _bind(
            cf, "CFStringCreateWithCString", p, p, c.c_char_p, u
        )
        self.attributes = _bind(
            cf, "CFDictionaryCreate", p, p, p, p, c.c_long, p, p
        )
        self.guest = _bind(sec, "SecCodeCopyGuestWithAttributes", i, p, p, u, p)
        self.requirement = _bind(
            sec, "SecRequirementCreateWithString", i, p, u, p
        )
        self.check = _bind(sec, "SecCodeCheckValidity", i, p, u, p)

    def peer(self, sock):
        # The socket's audit token identifies the process incarnation that
        # connected. A reused pid or a later exec must not claim that socket.
        _require(sock.family == socket.AF_UNIX)
        _require(
            sock.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE)
            == socket.SOCK_STREAM
        )
        pid = sock.getsockopt(_SOL_LOCAL, _PEER_PID)
        raw = sock.getsockopt(_SOL_LOCAL, _PEER_TOKEN, c.sizeof(_Token))
        _require(len(raw) == c.sizeof(_Token))
        token = _Token.from_buffer_copy(raw)
        _require(pid > 1 and pid == self.token_pid(token))
        _require(self.euid(token) == self.ruid(token) == os.geteuid())
        image = c.create_string_buffer(4096)
        _require(self.token_path(c.byref(token), image, len(image)) > 0)
        return pid, Path(os.fsdecode(image.value))

    def process(self, pid):
        _require(pid > 1)
        info = c.create_string_buffer(_BSD.size)
        size = self.pid_info(pid, _PROC_PIDTBSDINFO, 0, info, len(info))
        _require(size == len(info))
        actual, parent, uid, ruid, sec, usec = _BSD.unpack(info.raw)
        _require(pid == actual and uid == ruid == os.geteuid())
        _require(sec > 0 and usec < 1_000_000)
        image = c.create_string_buffer(4096)
        _require(self.pid_path(pid, image, len(image)) > 0)
        return _Process(
            pid, parent, sec * 1_000_000 + usec, Path(os.fsdecode(image.value))
        )

    def validate(self, pid, engine):
        # Verify the running code, not a replacement executable on disk.
        # Match these clients' Developer ID Application requirements.
        ident, team = _IDENTITIES[engine]
        rule = (
            f'identifier "{ident}" and anchor apple generic '
            "and certificate 1[field.1.2.840.113635.100.6.2.6] exists "
            "and certificate leaf[field.1.2.840.113635.100.6.1.13] exists "
            f'and certificate leaf[subject.OU] = "{team}"'
        )
        with ExitStack() as owners:

            def owned(value):
                _require(value)
                owners.callback(self.release, value)
                return value

            # kCFNumberSInt32Type=3, kCFStringEncodingUTF8=0x08000100.
            num = c.c_void_p(
                owned(self.number(None, 3, c.byref(c.c_int32(pid))))
            )
            attrs = owned(
                self.attributes(
                    None, c.byref(self.pid_key), c.byref(num), 1, None, None
                )
            )
            code = c.c_void_p()
            _require(self.guest(None, attrs, 0, c.byref(code)) == 0)
            owned(code.value)
            text = owned(self.string(None, rule.encode("ascii"), 0x08000100))
            req = c.c_void_p()
            _require(self.requirement(text, 0, c.byref(req)) == 0)
            owned(req.value)
            _require(self.check(code, 0, req) == 0)


@lru_cache(maxsize=1)
def _darwin():
    _require(sys.platform == "darwin")
    return _Darwin()


def alive(peer):
    """Reap abandoned contexts. Only identify() may authorize requests."""
    try:
        engine, pid, start = peer
        proc = _darwin().process(pid)
        return proc.start == start and _engine(proc.image) == engine
    except (AttributeError, OSError, ValueError, struct.error):
        return False


def identify(sock):
    """Return (engine, signed parent pid, parent start time in microseconds)."""
    try:
        _require(os.getuid() == os.geteuid())
        native = _darwin()
        peer_pid, peer_image = native.peer(sock)
        child = native.process(peer_pid)
        _require(peer_image == child.image == native.process(os.getpid()).image)
        parent = native.process(child.parent)
        _require(parent.start <= child.start)
        engine = _engine(parent.image)
        native.validate(parent.pid, engine)
        _require(native.process(parent.pid) == parent)
        _require(native.process(child.pid) == child)
        _require(native.peer(sock) == (peer_pid, peer_image))
        return engine, parent.pid, parent.start
    except (AttributeError, OSError, ValueError, struct.error):
        raise PermissionError("Unverified local agent") from None
