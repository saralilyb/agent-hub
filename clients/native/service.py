"""Private native endpoint attached to Athena's existing authorization proxy.

The normal mode keeps the installed HTTP handler. A distinct opt-in mode
exposes a single authenticated operation endpoint for the paired Mac.
"""

import contextlib
import importlib.util
import json
import os
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from memory_proxy import banks
from memory_proxy.guards import BANK, TOKEN, Refused, checked, fields, require
from memory_proxy.ledger import Ledger
from memory_proxy.server import unique, upstream_api

from . import diagnostics, tracing
from .backend import Backend
from .broker import Broker, Rejected
from .protocol import BUFFER, encode
from .workspaces import Registry


def read(path):
    st = path.lstat()
    require(
        stat.S_ISREG(st.st_mode)
        and st.st_uid == os.geteuid()
        and not st.st_mode & 0o077
        and st.st_nlink == 1
    )
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def create(path, data):
    with path.open("x") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(encode(data) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def existing(directory, bank, upstream):
    """Permit cleanup after suspension without creating or granting banks."""
    require(checked(bank, BANK).startswith("project-"))
    row = read(directory / (bank + ".json"))
    fields(row, bank)
    require(isinstance(row[bank], str) and row[bank])
    return banks.verify(upstream, bank, created_at=row[bank])


def enroll(home, registry, upstream, *, extra=None):
    """An absent bank must have a one-time operator request to be created."""
    from .remote import identity

    pins = {}
    directory = home / "approved"
    require(
        directory.is_dir()
        and directory.resolve() == directory
        and directory.stat().st_uid == os.geteuid()
        and not directory.stat().st_mode & 0o077
    )
    local = {space.bank for space in registry.entries.values()}
    extra = extra or {}
    require(local.isdisjoint(extra))
    for bank, project in extra.items():
        require(checked(bank, BANK).startswith("project-"))
        checked(project, TOKEN)
        # A change of origin also requires an operator decision.
        require(
            read(directory / (bank + ".enroll"))
            == {"create": bank, "project": project}
        )
    for space in registry.entries.values():
        # The first local release used a plain creation request. Preserve
        # it, but never discard a persisted project binding on promotion.
        bank = space.bank
        require(
            read(directory / (bank + ".enroll"))
            in (
                {"create": bank},
                {"create": bank, "project": identity(space)},
            )
        )
    for bank in sorted(local | set(extra)):
        pin = directory / (bank + ".json")
        if not pin.exists():
            for space in registry.entries.values():
                if space.bank == bank:
                    space.verify()

            # If an operation times out, never automatically retry an upsert.
            def mark(target):
                create(directory / (target + ".attempt"), {"attempted": target})

            created = banks.create(upstream, bank, before_put=mark)
            create(pin, created)
        pins.update(existing(directory, bank, upstream))
    return pins


class Endpoint(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 48

    def handle_error(self, request, client_address):
        # Never print requests, results, local paths or exception bodies.
        pass


class Request(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        reply = {"ok": False}
        label = "refused"
        message = None
        reason = "other"
        try:
            peer = self.server.identify(self.connection)
            raw = self.rfile.readline(16001)
            require(len(raw) <= 16000 and raw.endswith(b"\n"))
            message = json.loads(raw, object_pairs_hook=unique)
            started_ns = time.monotonic_ns()
            response = self.server.broker.handle(peer, message)
            reply = {"ok": True, "value": response}
            label = "accepted"
        except Refused as exc:
            label = "refused-" + str(exc.status)
            if isinstance(exc, Rejected):
                reason = exc.reason
        except (ConnectionError, TimeoutError):
            label = "unavailable"
            reason = "backend"
        except subprocess.SubprocessError:
            label = "unavailable"
            reason = "workspace"
        except Exception:
            label = "unavailable"
        payload = encode(reply).encode()
        if len(payload) >= BUFFER:
            payload = b'{"ok":false}'
            label = "unavailable"
        if isinstance(message, dict):
            if message.get("event") == "call" and (
                label == "accepted"
                or reason in ("backend", "rate_limit", "conflict")
            ):
                tracing.emit(
                    self.server.home,
                    peer[0],
                    message.get("tool"),
                    "ok" if label == "accepted" else "error",
                    started_ns,
                )
            if label == "accepted":
                diagnostics.observe(
                    self.server.home, peer[0], message, response
                )
            else:
                diagnostics.rejected(self.server.home, peer[0], message, reason)
        if self.server.observer:
            self.server.observer(label)
        self.wfile.write(payload + b"\n")


@contextlib.contextmanager
def endpoint(home, broker, identify, observer=None):
    path = home / "project.sock"
    if os.path.lexists(path):
        # The exclusive ledger lock is already held for this home.
        st = path.lstat()
        require(
            stat.S_ISSOCK(st.st_mode)
            and st.st_uid == os.geteuid()
            and st.st_nlink == 1
        )
        path.unlink()
    with Endpoint(str(path), Request) as server:
        path.chmod(0o600)
        server.home = home
        server.identify = identify
        server.broker = broker
        server.observer = observer
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield
        finally:
            server.shutdown()
            worker.join()
            if path.is_socket():
                path.unlink()


def registry_for(home, host):
    require(
        home.resolve() == home
        and home.is_dir()
        and home.stat().st_uid == os.geteuid()
        and not home.stat().st_mode & 0o077
    )
    config = read(home / "policy.json")
    fields(config, "roots", "banks", "writes", "host")
    require(
        config["host"] == host
        and os.uname().nodename.split(".")[0].lower() == config["host"]
    )
    registry = Registry(config["roots"], config["banks"])
    require(set(read(home / "roots.json")) == set(map(str, registry.entries)))
    return config, registry


def yuu(home):
    from .keychain import Keychain
    from .peer import alive, identify
    from .remote import projects
    from .remote_client import connect

    config, registry = registry_for(home, "yuu")
    with contextlib.closing(Ledger(home / "receipts.sqlite")) as ledger:
        pairing = read(home / "athena.json")
        link = connect(
            ledger,
            pairing,
            projects(registry, pairing["grants"]),
            config["writes"],
            Keychain(),
        )
        broker = Broker(
            registry, link, config["writes"], alive=alive, probe=link
        )
        serve_local(home, broker, identify)


@contextlib.contextmanager
def paired_ready(home, route):
    """Announce attachment to the local updater, never grant authority.

    Endpoint startup follows route attachment. The HTTP handler can still
    refuse anonymous requests when no grants are live. Bind this signal
    to one instance of the listening socket and withdraw it before close.
    """
    marker = home / "paired.ready"
    published = None
    try:
        if route is not None and route.grants:
            sock = (home / "project.sock").lstat()
            require(stat.S_ISSOCK(sock.st_mode))
            data = {
                "pid": os.getpid(),
                "device": sock.st_dev,
                "inode": sock.st_ino,
                "ctime_ns": sock.st_ctime_ns,
            }
            # A crash can leave a stale record. Replace only our format.
            if os.path.lexists(marker):
                require(marker.lstat().st_size <= 256)
                previous = read(marker)
                fields(previous, *data)
                require(all(type(n) is int for n in previous.values()))
            with tempfile.TemporaryDirectory(dir=home) as directory:
                staged = Path(directory) / "ready"
                create(staged, data)
                written = staged.lstat()
                staged.replace(marker)
                published = written
    except Exception:
        # An optional diagnostic must never interrupt either broker.
        print("Pairing signal unavailable", file=sys.stderr, flush=True)
    try:
        yield
    finally:
        if published is not None:
            with contextlib.suppress(OSError):
                if os.path.samestat(published, marker.lstat()):
                    marker.unlink()


def serve_local(home, broker, identify, route=None):
    with endpoint(home, broker, identify), paired_ready(home, route):
        print("Local project memory ready", file=sys.stderr, flush=True)
        while True:
            try:
                unresolved = broker.maintain(
                    filter_pending=route.cleanup if route else None
                )
                if unresolved:
                    print(
                        "Local project cleanup pending",
                        file=sys.stderr,
                        flush=True,
                    )
            except Exception:
                print(
                    "Local project cleanup failed",
                    file=sys.stderr,
                    flush=True,
                )
            time.sleep(30)


def attach(home, upstream, quick, route=None):
    from .peer import alive, identify
    from .remote import projects, roles, standalone

    config, registry = registry_for(home, "athena")
    with contextlib.closing(Ledger(home / "receipts.sqlite")) as ledger:
        pins = enroll(home, registry, upstream)
        for bank in ledger.sent_banks() - pins.keys():
            pins.update(existing(home / "approved", bank, upstream))
        require(ledger.sent_banks() <= pins.keys())
        paired = None
        if route is not None:
            try:
                path = home / "yuu-projects.json"
                rows = read(path) if os.path.lexists(path) else []
                extra = standalone(registry, rows)
                grants = read(home / "yuu-grants.json")
                identities = projects(registry, grants, extra=extra)
                keys = dict(roles(grants, identities, config["writes"]))
                require(not route.excluded.intersection(keys))
                selected = {k: v for k, v in extra.items() if k in identities}
                if selected:
                    pins.update(
                        enroll(home, registry, upstream, extra=selected)
                    )
                paired = grants, identities
            except Exception:
                # A failed laptop deployment cannot disable local service.
                print(
                    "Remote project memory inactive",
                    file=sys.stderr,
                    flush=True,
                )
        backend = Backend(ledger, upstream, config["host"], pins=pins)
        probe = Backend(ledger, quick, config["host"], pins=pins)
        broker = Broker(
            registry, backend, config["writes"], alive=alive, probe=probe
        )
        if paired is not None:
            try:
                route.attach(
                    Backend(ledger, upstream, "yuu", pins=pins),
                    Backend(ledger, quick, "yuu", pins=pins),
                    *paired,
                    config["writes"],
                )
            except Exception:
                # The existing Athena path must survive a bad remote file.
                print(
                    "Remote project memory inactive",
                    file=sys.stderr,
                    flush=True,
                )
        try:
            serve_local(home, broker, identify, route)
        finally:
            if route is not None:
                route.detach()


def guarded_attach(home, url, key, route=None):
    # Native misconfiguration must not interrupt any existing HTTP clients.
    delay = 2
    while True:
        try:
            attach(
                home,
                upstream_api(url, key),
                upstream_api(url, key, timeout=0.2),
                route,
            )
            return
        except Exception:
            # Podman can become ready after the HTTP listener. A completed
            # .attempt still makes a second upsert impossible.
            print("Local project memory inactive", file=sys.stderr, flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 300)


def run(home, path, policy, bind, port, *, linked=False):
    require(bind == "127.0.0.1" and port == "18891")
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path)
    spec = importlib.util.spec_from_file_location("stock", path)
    stock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stock)
    route, request = None, stock.Handler
    if linked:
        from memory_proxy.guards import sha
        from memory_proxy.server import handler

        from .remote import PATH, Route

        route = Route()
        request = handler(stock.Handler, route, native_path=PATH)
    with stock.ThreadingHTTPServer((bind, int(port)), request) as server:
        server.policy, server.upstream_key = stock.load_policy(policy)
        if linked:
            try:
                route.excluded = {sha(server.upstream_key)}
                route.excluded.update(
                    row["key_sha256"]
                    for row in server.policy["clients"].values()
                )
            except (KeyError, TypeError, AttributeError):
                # If credential separation cannot be verified, keep the
                # bound handler denying requests and the stock proxy alive.
                route = None
        thread = threading.Thread(
            target=guarded_attach,
            args=(home, server.policy["upstream"], server.upstream_key, route),
            daemon=True,
        )
        thread.start()
        server.serve_forever()
