"""Private native endpoint attached to Athena's existing authorization proxy.

The HTTP handler, HTTP client policy and tenant key loader stay with the
installed service. The new tools are unreachable on its TCP listener.
"""

import contextlib
import importlib.util
import json
import os
import socketserver
import stat
import sys
import threading
import time
from pathlib import Path

from memory_proxy import banks
from memory_proxy.guards import Refused, fields, require
from memory_proxy.ledger import Ledger
from memory_proxy.server import unique, upstream_api

from .backend import Backend
from .broker import Broker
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


def enroll(home, registry, upstream):
    """An absent bank must have a one-time operator request to be created."""
    pins = {}
    directory = home / "approved"
    require(
        directory.is_dir()
        and directory.resolve() == directory
        and directory.stat().st_uid == os.geteuid()
        and not directory.stat().st_mode & 0o077
    )
    for bank in sorted({space.bank for space in registry.entries.values()}):
        pin = directory / (bank + ".json")
        if not pin.exists():
            pending = directory / (bank + ".enroll")
            require(read(pending) == {"create": bank})
            for space in registry.entries.values():
                if space.bank == bank:
                    space.verify()

            # If an operation times out, never automatically retry an upsert.
            def mark(target):
                create(directory / (target + ".attempt"), {"attempted": target})

            created = banks.create(upstream, bank, before_put=mark)
            create(pin, created)
        row = read(pin)
        fields(row, bank)
        pins.update(banks.verify(upstream, bank, created_at=row[bank]))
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
        try:
            peer = self.server.identify(self.connection)
            raw = self.rfile.readline(16001)
            require(len(raw) <= 16000 and raw.endswith(b"\n"))
            message = json.loads(raw, object_pairs_hook=unique)
            response = self.server.broker.handle(peer, message)
            reply = {"ok": True, "value": response}
            label = "accepted"
        except Refused as exc:
            label = "refused-" + str(exc.status)
        except Exception:
            label = "unavailable"
        if self.server.observer:
            self.server.observer(label)
        payload = encode(reply).encode()
        if len(payload) >= BUFFER:
            payload = b'{"ok":false}'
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


def attach(home, upstream, quick):
    from .peer import alive, identify

    require(
        home.resolve() == home
        and home.is_dir()
        and home.stat().st_uid == os.geteuid()
        and not home.stat().st_mode & 0o077
    )
    config = read(home / "policy.json")
    fields(config, "roots", "banks", "writes", "host")
    require(
        config["host"] == "athena"
        and os.uname().nodename.split(".")[0].lower() == config["host"]
    )
    registry = Registry(config["roots"], config["banks"])
    require(set(read(home / "roots.json")) == set(map(str, registry.entries)))
    with contextlib.closing(Ledger(home / "receipts.sqlite")) as ledger:
        pins = enroll(home, registry, upstream)
        require(ledger.sent_banks() <= pins.keys())
        backend = Backend(ledger, upstream, config["host"], pins=pins)
        probe = Backend(ledger, quick, config["host"], pins=pins)
        broker = Broker(
            registry, backend, config["writes"], alive=alive, probe=probe
        )
        with endpoint(home, broker, identify):
            print("Local project memory ready", file=sys.stderr, flush=True)
            while True:
                try:
                    unresolved = broker.maintain()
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


def guarded_attach(home, url, key):
    # Native misconfiguration must not interrupt any existing HTTP clients.
    delay = 2
    while True:
        try:
            attach(
                home,
                upstream_api(url, key),
                upstream_api(url, key, timeout=0.2),
            )
            return
        except Exception:
            # Podman can become ready after the HTTP listener. A completed
            # .attempt still makes a second upsert impossible.
            print("Local project memory inactive", file=sys.stderr, flush=True)
            time.sleep(delay)
            delay = min(delay * 2, 300)


def run(home, path, policy, bind, port):
    require(bind == "127.0.0.1" and port == "18891")
    path = Path(path)
    require(path.is_absolute() and path.resolve() == path)
    spec = importlib.util.spec_from_file_location("stock", path)
    stock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stock)
    with stock.ThreadingHTTPServer((bind, int(port)), stock.Handler) as server:
        server.policy, server.upstream_key = stock.load_policy(policy)
        thread = threading.Thread(
            target=guarded_attach,
            args=(home, server.policy["upstream"], server.upstream_key),
            daemon=True,
        )
        thread.start()
        server.serve_forever()
