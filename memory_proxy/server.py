"""Opt-in extension to the existing loopback Hindsight authorization proxy."""

import argparse
import http.client
import importlib.util
import json
import os
import re
import sys
import threading
from pathlib import Path
from urllib.parse import urlsplit

from . import banks
from .gateway import Gateway
from .guards import Refused, fields, require, sha
from .ledger import Ledger
from .loopback import ThreadedLocalHTTPServer


def upstream_api(url, key, *, timeout=60):
    parts = urlsplit(url)
    require(
        parts.scheme == "http"
        and parts.hostname in ("127.0.0.1", "::1")
        and parts.port
        and parts.path in ("", "/")
        and not parts.query
        and not parts.fragment
        and not parts.username
        and key
    )

    def call(method, path, data=None):
        conn = http.client.HTTPConnection(
            parts.hostname, parts.port, timeout=timeout
        )
        try:
            payload = json.dumps(data).encode() if data is not None else None
            conn.request(
                method,
                path,
                payload,
                {
                    "Authorization": f"Bearer {key}",
                    "Content-Type": "application/json",
                },
            )
            response = conn.getresponse()
            raw = response.read(2_000_001)
            require(len(raw) <= 2_000_000, 502)
            if response.status >= 300:
                return response.status, {}
            return response.status, json.loads(raw) if raw else {}
        finally:
            conn.close()

    return call


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs), 400)
    return result


def handler(base, gateway, *, native_path=None):
    class Handler(base):
        def log_message(self, *args):
            pass

        def do_POST(self):
            if native_path is not None:
                if self.path != native_path:
                    return super().do_POST()
                return self.bound_post()
            if not self.path.startswith("/memory/") and not re.fullmatch(
                r"/v1/default/banks/[^/]+/sessions/[^/]+",
                self.path,
            ):
                return super().do_POST()
            # A stock client's own requests keep the legacy deny-by-default
            # policy. Never fall back to it for a failed bound request.
            if not self.path.startswith("/memory/") and not self.headers.get(
                "Authorization", ""
            ).startswith("Bearer session."):
                return super().do_POST()
            return self.bound_post()

        def bound_post(self):
            self.close_connection = True
            try:
                require(
                    self.headers.get_all("Transfer-Encoding") is None
                    and self.headers.get_all("Content-Encoding") is None
                    and self.headers.get_all("Origin") is None
                    and self.headers.get_content_type() == "application/json",
                    400,
                )
                auth = self.headers.get_all("Authorization", [])
                require(len(auth) == 1 and auth[0].startswith("Bearer "), 401)
                token = auth[0][7:]
                if native_path is not None:
                    require(re.fullmatch(r"native\.[a-f0-9]{64}", token), 401)
                    token = token.removeprefix("native.")
                else:
                    is_session = (
                        self.path == "/memory/close"
                        or self.path.startswith("/v1/")
                    )
                    require(is_session == token.startswith("session."), 401)
                sizes = self.headers.get_all("Content-Length", [])
                require(
                    len(sizes) == 1
                    and re.fullmatch("[0-9]{1,5}", sizes[0])
                    and int(sizes[0]) <= 16384,
                    400,
                )
                self.connection.settimeout(15)
                raw = self.rfile.read(int(sizes[0]))
                require(len(raw) == int(sizes[0]), 400)
                try:
                    body = json.loads(raw.decode(), object_pairs_hook=unique)
                except (ValueError, RecursionError):
                    raise Refused(400) from None
                require(isinstance(body, dict), 400)
                result = gateway.handle(
                    token.removeprefix("session."), self.path, body
                )
                code = 200
            except Refused as exc:
                code, result = exc.status, {"error": "refused"}
            except Exception:
                code, result = 502, {"error": "unavailable"}
            self.reply(code, result)

        def reply(self, code, result):
            raw = json.dumps(result, allow_nan=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(raw)

    return Handler


def extension(stock, policy_path, settings_path, ledger_path):
    # Use the installed proxy's loader. No tenant key in a new config.
    policy, key = stock.load_policy(policy_path)
    settings = Path(settings_path)
    require(
        settings.resolve() == settings
        and settings.is_file()
        and settings.stat().st_uid == os.geteuid()
        and not settings.stat().st_mode & 0o077
    )
    config = json.loads(settings.read_bytes(), object_pairs_hook=unique)
    fields(
        config,
        "service_sha256",
        "issuers",
        "retains_per_hour",
        "reviewed_banks",
    )
    approvals = config.pop("reviewed_banks")
    require({v["bank"] for v in config["issuers"].values()} <= approvals.keys())
    existing = {c["key_sha256"] for c in policy["clients"].values()}
    if key:
        existing.add(sha(key))
    require(
        not existing.intersection(config["issuers"])
        and config["service_sha256"] not in existing
    )
    upstream = upstream_api(policy["upstream"], key)
    checked = banks.scoped(upstream, approvals)
    ledger = Ledger(ledger_path)
    try:
        gateway = Gateway(config, ledger, checked)
        return gateway, policy, key, upstream, approvals
    except BaseException:
        ledger.close()
        raise


def supervise(gateway, stopping):
    """Never make the existing proxy wait on, or exit for, failed cleanup."""
    while not stopping.is_set():
        try:
            result = gateway.sweep()
            if result["checked"]:
                print(json.dumps({"memory_cleanup": result}), flush=True)
        except Exception:
            print("Memory cleanup unavailable", file=sys.stderr, flush=True)
        stopping.wait(60)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("init-ledger").add_argument("ledger", type=Path)
    for action in ("verify-bank", "create-bank", "restore-check", "serve"):
        sub = commands.add_parser(action)
        sub.add_argument("stock", type=Path)
        sub.add_argument("policy")
        if action.endswith("-bank"):
            sub.add_argument("bank")
        else:
            sub.add_argument("settings")
            sub.add_argument("ledger")
        if action == "serve":
            sub.add_argument("--port", type=int, default=18891)
    args = parser.parse_args()
    if args.action == "init-ledger":
        Ledger(args.ledger, create=True).close()
        return
    require(
        args.stock.resolve() == args.stock
        and args.stock.is_file()
        and args.stock.stat().st_uid in (0, os.geteuid())
        and not args.stock.stat().st_mode & 0o022
    )
    module = importlib.util.spec_from_file_location("stock", args.stock)
    stock = importlib.util.module_from_spec(module)
    module.loader.exec_module(stock)
    if args.action.endswith("-bank"):
        policy, key = stock.load_policy(args.policy)
        call = upstream_api(policy["upstream"], key)
        check = banks.verify if args.action == "verify-bank" else banks.create
        print(json.dumps(check(call, args.bank)))
        return
    gateway, policy, key, upstream, approvals = extension(
        stock, args.policy, args.settings, args.ledger
    )
    if args.action == "restore-check":
        try:
            result = gateway.sweep(restore=True)
            if result["pending"]:
                raise SystemExit("Keep restored sessions quarantined")
            banks.restored(upstream, approvals, gateway.ledger)
            print(json.dumps(result))
        finally:
            gateway.ledger.close()
        return
    with ThreadedLocalHTTPServer(
        ("127.0.0.1", args.port), handler(stock.Handler, gateway)
    ) as server:
        server.policy, server.upstream_key = policy, key
        stopping = threading.Event()
        worker = threading.Thread(
            target=supervise,
            args=(gateway, stopping),
            daemon=True,
        )
        worker.start()
        try:
            server.serve_forever()
        finally:
            stopping.set()
            worker.join(timeout=5)


if __name__ == "__main__":
    main()
