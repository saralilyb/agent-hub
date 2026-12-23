"""Negative HTTP tests with a local legacy route. No upstream database."""

import http.client
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler

import pytest
from context_stack import token

from memory_proxy.guards import Refused
from memory_proxy.loopback import LocalHTTPServer, ThreadedLocalHTTPServer
from memory_proxy.server import handler, upstream_api


class Legacy(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        # Match the stock handler. Closing with a request still buffered
        # can reset the peer before it receives the response on macOS.
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(418)
        self.send_header("Content-Length", "0")
        self.end_headers()


class Stub:
    def __init__(self):
        self.calls = []

    def handle(self, key, path, data):
        self.calls.append((key, path))
        if path == "/memory/broken":
            raise ValueError("PRIVATE FIXTURE")
        if path == "/memory/denied":
            raise Refused()
        return {"ok": True}


@pytest.fixture
def api(monkeypatch):
    def unexpected(*args):
        raise AssertionError("No reverse DNS on loopback")

    monkeypatch.setattr(socket, "getfqdn", unexpected)
    stub = Stub()
    with ThreadedLocalHTTPServer(
        ("127.0.0.1", 0), handler(Legacy, stub)
    ) as httpd:
        worker = threading.Thread(
            target=httpd.serve_forever, args=(0.02,), daemon=True
        )
        worker.start()

        def request(path, key, raw=b"{}", *, extra=None):
            conn = http.client.HTTPConnection(
                "127.0.0.1", httpd.server_port, timeout=3
            )
            try:
                conn.putrequest("POST", path)
                conn.putheader("Authorization", "Bearer " + key)
                conn.putheader("Content-Type", "application/json")
                conn.putheader("Content-Length", str(len(raw)))
                if extra:
                    conn.putheader(*extra)
                conn.endheaders(raw)
                res = conn.getresponse()
                answer = res.read()
                assert b"PRIVATE" not in answer and key.encode() not in answer
                if res.status != 418:
                    assert res.getheader("Cache-Control") == "no-store"
                    assert json.loads(answer).keys() in ({"ok"}, {"error"})
                return res.status
            finally:
                conn.close()

        try:
            yield request, stub
        finally:
            httpd.shutdown()
            worker.join()


def test_no_failed_bound_fallback(api):
    request, stub = api
    key = token()
    raw = "/v1/default/banks/project-local/sessions/fixture"
    assert request(raw, key) == 418
    assert request("/v1/default/banks/shared/memories", key) == 418
    assert request("/memory/open", "session." + key) == 401
    assert request("/memory/close", key) == 401
    assert not stub.calls
    assert request("/memory/denied", key) == 403
    assert request("/memory/broken", key) == 502
    assert request(raw, "session." + key) == 200
    assert stub.calls[-1] == (key, raw)


def test_ambiguous_or_excessive_body(api):
    request, stub = api
    for raw in (
        b"[]",
        b'{"x":1,"x":2}',
        b'{"x":{"k":0,"k":1}}',
        b"\xff",
        b" " * 16385,
    ):
        assert request("/memory/open", token(), raw) == 400
    for extra in (
        ("Origin", "file://"),
        ("Content-Length", "2"),
        ("Transfer-Encoding", "chunked"),
        ("Content-Encoding", "gzip"),
        ("Authorization", "Bearer other"),
    ):
        assert request("/memory/open", token(), extra=extra) in (400, 401)
    assert not stub.calls


def test_raw_server_only_on_private_loopback():
    with pytest.raises(ValueError):
        LocalHTTPServer(("0.0.0.0", 0), Legacy)
    for url in (
        "http://untrusted:80",
        "http://user@127.0.0.1:80",
        "http://127.0.0.1:8080/path",
        "https://127.0.0.1:80",
    ):
        with pytest.raises(Refused):
            upstream_api(url, token())
