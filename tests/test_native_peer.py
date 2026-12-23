"""Offline tests of the macOS client boundary. No agent/profile access."""

import ctypes as c
import os
import socket
import struct
import sys
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from clients.native import peer


class AgentImages(unittest.TestCase):
    def test_approved_paths(self):
        cases = {
            ".local/bin/agy": "antigravity",
            ".local/share/claude/versions/bundles/"
            "2.1.356@abc.def/claude.app/Contents/MacOS/claude": "claude",
            ".codex/packages/standalone/releases/"
            "0.179.0-aarch64-apple-darwin/bin/codex": "codex",
            ".codex/packages/app-server-daemon/releases/"
            "0.180.0-alpha.5-x86_64-apple-darwin/bin/codex": "codex",
        }
        local = ".codex/packages/app-server-daemon/releases/local-" + "a" * 64
        bundle = "-aarch64-apple-darwin/CodexCLI.app/Contents/MacOS/codex"
        cases[local + bundle] = "codex"
        for subpath, engine in cases.items():
            with self.subTest(engine=engine):
                self.assertEqual(peer._engine(Path.home() / subpath), engine)
        self.assertEqual(peer._engine(peer._DESKTOP), "codex")

    def test_reject_similar_or_unmanaged_images(self):
        for subpath in (
            "tmp/agy",
            ".local/bin/agy-backup",
            ".local/share/claude/versions/bundles/"
            "2.1.0/untrusted/claude.app/Contents/MacOS/claude",
            ".codex/packages/custom/releases/"
            "0.179.0-aarch64-apple-darwin/bin/codex",
            ".codex/packages/standalone/current/bin/codex",
            ".codex/packages/standalone/releases/../bin/codex",
            "/Applications/ChatGPT.app/Contents/Resources/codex-cli/bin/codex",
            "/tmp/ChatGPT.app/Contents/MacOS/codex",
        ):
            with self.subTest(subpath=subpath):
                with self.assertRaises(PermissionError):
                    peer._engine(Path.home() / subpath)


class ClientBinding(unittest.TestCase):
    def setUp(self):
        self.service = peer._Process(5010, 1, 1, Path("/fixture/Python"))
        self.parent = peer._Process(5011, 2, 3, peer._DESKTOP)
        self.child = peer._Process(5012, 5011, 4, self.service.image)
        self.native = Mock()
        self.native.peer.return_value = self.child.pid, self.child.image
        self.sequence = [
            self.child,
            self.service,
            self.parent,
            self.parent,
            self.child,
        ]
        self.sock = object()

    def identify(self):
        self.native.process.side_effect = self.sequence
        with patch.object(peer, "_darwin", return_value=self.native):
            return peer.identify(self.sock)

    def test_identity_is_parent_not_python(self):
        self.assertEqual(self.identify(), ("codex", 5011, 3))
        self.native.validate.assert_called_once_with(5011, "codex")

    def test_maintenance_never_reuses_a_recycled_process(self):
        self.native.process.return_value = self.parent
        with patch.object(peer, "_darwin", return_value=self.native):
            self.assertTrue(peer.alive(("codex", 5011, 3)))
            self.assertFalse(peer.alive(("claude", 5011, 3)))
            self.assertFalse(peer.alive(("codex", 5011, 1)))
            self.native.process.side_effect = ProcessLookupError()
            self.assertFalse(peer.alive(("codex", 5011, 3)))

    def test_reject_changed_process_or_wrong_interpreter(self):
        for index, changes in (
            (1, {"image": Path("/different/Python")}),
            (0, {"image": Path("/different/Python")}),
            (0, {"start": 2}),
            (2, {"image": Path("/usr/bin/false")}),
            (3, {"start": 4}),
            (3, {"image": Path("/other/codex")}),
            (4, {"parent": 1}),
            (4, {"start": 7}),
        ):
            with self.subTest(index=index, changes=changes):
                original = self.sequence[index]
                self.sequence[index] = original._replace(**changes)
                with self.assertRaises(PermissionError):
                    self.identify()
                self.sequence[index] = original

    def test_kernel_rejection_and_signature_failure(self):
        for exc in (ProcessLookupError(), PermissionError(), OSError()):
            with self.subTest(exc=type(exc)):
                self.native.validate.side_effect = exc
                with self.assertRaises(PermissionError):
                    self.identify()

    def test_reject_changed_socket_peer(self):
        self.native.peer.side_effect = [
            (5012, self.child.image),
            (5013, self.child.image),
        ]
        with self.assertRaises(PermissionError):
            self.identify()

    def test_reject_different_real_uid(self):
        with patch.object(os, "getuid", return_value=os.geteuid() + 1):
            with self.assertRaises(PermissionError):
                self.identify()


class DarwinFields(unittest.TestCase):
    def setUp(self):
        self.native = peer._Darwin.__new__(peer._Darwin)
        self.uid = os.geteuid()

    def test_process_owner_and_start_fields(self):
        raw = bytearray(136)

        def info(pid, flavor, arg, buffer, length):
            self.assertEqual((pid, flavor, arg, length), (52, 3, 0, 136))
            buffer.raw = bytes(raw)
            return 136

        def path(pid, buffer, length):
            buffer.value = b"/usr/bin/example"
            return len(buffer.value)

        self.native.pid_info = info
        self.native.pid_path = path
        struct.pack_into("=III", raw, 12, 52, 42, self.uid)
        struct.pack_into("=I", raw, 28, self.uid)
        struct.pack_into("=QQ", raw, 120, 1234567, 321)
        actual = self.native.process(52)
        self.assertEqual(actual.parent, 42)
        self.assertEqual(actual.start, 1234567000321)
        for index in (12, 20, 28):
            with self.subTest(offset=index):
                raw[index] ^= 1
                with self.assertRaises(PermissionError):
                    self.native.process(52)
                raw[index] ^= 1
        self.native.pid_info = lambda *args: 120
        with self.assertRaises(PermissionError):
            self.native.process(52)

    def test_peer_audit_token_must_match_socket(self):
        sock = Mock(family=socket.AF_UNIX)
        self.native.token_pid = Mock(return_value=51)
        self.native.euid = Mock(return_value=self.uid)
        self.native.ruid = Mock(return_value=self.uid)
        self.native.token_path = Mock(return_value=0)
        for pid, size, uid in (
            (51, 31, self.uid),
            (52, 32, self.uid),
            (51, 32, self.uid + 1),
            (51, 32, self.uid),  # audit-token process no longer exists
        ):
            with self.subTest(pid=pid, size=size, uid=uid):
                sock.getsockopt.side_effect = [
                    socket.SOCK_STREAM,
                    pid,
                    bytes(size),
                ]
                self.native.ruid.return_value = uid
                with self.assertRaises(PermissionError):
                    self.native.peer(sock)
        self.native.token_path.assert_called_once()


@unittest.skipUnless(sys.platform == "darwin", "Darwin ABI")
class DarwinABI(unittest.TestCase):
    def test_real_local_socket_and_negative_signature(self):
        native = peer._darwin()
        self.assertEqual(c.sizeof(peer._Token), 32)
        proc = native.process(os.getpid())
        self.assertEqual(proc.parent, os.getppid())
        self.assertGreater(proc.start, 0)
        a, b = socket.socketpair()
        with a, b:
            self.assertEqual(native.peer(a), (os.getpid(), proc.image))
        # The test interpreter cannot satisfy any agent's requirement.
        for engine in ("codex", "claude", "antigravity"):
            with self.subTest(engine=engine):
                with self.assertRaises(PermissionError):
                    native.validate(os.getpid(), engine)
