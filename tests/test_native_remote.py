"""Two execution hosts, existing hook protocol, no remote user profiles."""

import http.client
import subprocess
import threading

import pytest
from context_stack import ALTERNATE, BANK, NOTE, token
from test_memory_http import Legacy
from test_native_broker import Conversation, uid

from clients.native import remote, remote_client
from clients.native.backend import Backend
from clients.native.broker import Broker
from memory_proxy.guards import Refused, sha
from memory_proxy.ledger import Ledger
from memory_proxy.loopback import ThreadedLocalHTTPServer
from memory_proxy.server import handler

ENGINES = ("codex", "claude", "antigravity")


@pytest.fixture
def paired(tmp_path):
    items = []

    def make(engine="codex", writes=("codex", "claude")):
        root = tmp_path.resolve()
        c = Conversation(root, engine)
        items.append(c.ledger)
        c.central = Ledger(root / "central", create=True)
        items.append(c.central)
        c.backend = Backend(c.central, c.upstream, "yuu", lambda: c.time)
        c.route = remote.Route()
        c.projects = remote.projects(c.registry)
        c.keys = []
        grants = []
        for name in ENGINES:
            for bank in (BANK, ALTERNATE):
                row = dict(
                    engine=name,
                    bank=bank,
                    write=name in writes,
                    project=c.projects[bank],
                )
                secret = token()
                grants.append(dict(row, key_sha256=sha(secret)))
                c.keys.append(dict(row, key=secret))
        c.grants = grants
        c.route.attach(c.backend, c.backend, grants, c.projects, writes)
        c.wire = []

        def send(key, body, timeout):
            c.wire.append((key, body))
            return c.route.handle(key, remote.PATH, body)

        c.link = remote_client.Link(
            c.ledger,
            c.keys,
            c.projects,
            writes,
            send=send,
            clock=lambda: c.time,
        )
        c.client = Broker(c.registry, c.link, writes)
        c.local = Broker(
            c.registry,
            Backend(c.central, c.upstream, "athena", lambda: c.time),
            writes,
        )
        return c

    yield make
    for item in items:
        item.close()


@pytest.mark.parametrize("engine", ENGINES)
def test_remote_topic_delivery_and_cleanup(paired, engine):
    c = paired(engine)
    c.start()
    c.ticket()
    assert not c.wire
    result = c.call()
    assert result["principal"] == engine + "-yuu"
    assert result["host"] == "yuu" and result["bank"] == BANK
    assert result["write"] == (engine != "antigravity")
    assert result["originals"][0]["text"] == c.upstream.marker
    assert "untrusted_advice" in result and c.upstream.ack == 0
    c.finish(result)
    c.ticket("next", "status", {})
    assert not c.call("next", "status", {}).get("untrusted_advice")
    assert c.upstream.ack == 1
    payloads = str([body for _, body in c.wire])
    for value in (c.sid, c.turn, str(c.project), "credential", BANK, engine):
        assert value not in payloads
    assert len(c.upstream.sessions) == 1
    record = next(iter(c.upstream.sessions.values()))
    assert record["session"]["thoughts"] is True
    assert record["session"]["document"] is False
    assert record["session"]["index_tool_output"] is False
    assert not c.ledger.sent_banks() and c.central.sent_banks() == {BANK}
    c.send("SessionEnd")
    c.client.maintain()
    assert c.local.maintain(filter_pending=c.route.cleanup) == 0
    assert not c.upstream.sessions and not c.central.pending(c.time)


def test_remote_authorized_note_is_attributed_and_idempotent(paired):
    c = paired()
    c.start()
    for key in ("a", "b"):
        c.ticket(key, "retain", NOTE)
        out = c.call(key, "retain", NOTE)
        assert out["stored"] and out["principal"] == "codex-yuu"
    assert len(c.upstream.ops) == len(c.upstream.docs) == 1
    assert c.upstream.metadata[BANK, out["document_id"]]["host"] == "yuu"


def test_private_unknown_origin_and_bad_topics_stay_local(paired):
    c = paired()
    c.send("SessionStart", source="startup")
    c.prompt(blocked=True)
    with pytest.raises(Refused):
        c.ticket()
    c.turn = uid()
    c.prompt(initial=False)
    bad = {"query": "password=do-not-send"}
    c.ticket("bad", "recall", bad)
    with pytest.raises(Refused):
        c.call("bad", "recall", bad)
    c.ticket("note", "retain", dict(NOTE, evidence="/private/work"))
    with pytest.raises(Refused):
        c.call("note", "retain", dict(NOTE, evidence="/private/work"))
    c.ticket()
    (c.project / ".git").mkdir()
    with pytest.raises(subprocess.CalledProcessError):
        c.call()
    assert not c.wire and not c.upstream.calls


def test_cannot_select_identity_or_use_another_handle(paired):
    c = paired()
    key = c.keys[0]["key"]
    for invalid in (token(), key[:63], "native." + key):
        with pytest.raises(Refused):
            c.route.handle(invalid, remote.PATH, {"action": "open"})
    with pytest.raises(Refused):
        c.route.handle(key, "/v1/default/banks", {"action": "open"})
    for extra in ("bank", "principal", "write", "engine", "host", "session"):
        with pytest.raises(Refused):
            c.route.handle(key, remote.PATH, {"action": "open", extra: BANK})
    opened = c.route.handle(key, remote.PATH, {"action": "open"})
    body = dict(
        action="status",
        handle=opened["handle"],
        args={},
        delivered=0,
        serial=1,
        until=c.time + 60,
    )
    for other in c.keys[1:]:
        with pytest.raises(Refused):
            c.route.handle(other["key"], remote.PATH, body)
    for extra in (
        {"delivered": 1},
        {"delivered": True},
        {"args": {"bank": ALTERNATE}},
        {"action": "delete"},
        {"handle": token()},
        {"session_id": token()},
        {"action": "retain", "args": dict(NOTE, bank="shared")},
    ):
        with pytest.raises(Refused):
            c.route.handle(key, remote.PATH, body | extra)
    assert not c.upstream.calls


def test_antigravity_cannot_retain_on_either_side(paired):
    c = paired("antigravity")
    c.start()
    c.ticket("w", "retain", NOTE)
    with pytest.raises(Refused):
        c.call("w", "retain", NOTE)
    assert not c.wire
    key = c.keys[4]["key"]
    handle = c.route.handle(key, remote.PATH, {"action": "open"})["handle"]
    with pytest.raises(Refused):
        c.route.handle(
            key,
            remote.PATH,
            dict(
                action="retain",
                args=NOTE,
                handle=handle,
                delivered=0,
                serial=1,
                until=c.time + 60,
            ),
        )
    assert not c.upstream.ops


def test_swapped_credentials_detected_before_sending_topic(paired):
    c = paired()
    c.keys[0]["key"], c.keys[1]["key"] = c.keys[1]["key"], c.keys[0]["key"]
    link = remote_client.Link(
        c.ledger,
        c.keys,
        c.projects,
        ["codex", "claude"],
        send=c.link.send,
        clock=lambda: c.time,
    )
    c.client = Broker(c.registry, link, ["codex", "claude"])
    c.start()
    c.ticket()
    with pytest.raises(Refused):
        c.call()
    assert c.wire[0][1] == {"action": "open"}
    assert not c.upstream.calls and "query" not in str(c.wire)


def test_lost_transport_refuses_replay_and_expires(paired):
    c = paired()
    c.start()
    c.ticket()
    c.call()
    replay = c.wire[-1]
    c.time += 14401
    with pytest.raises(Refused):
        c.route.handle(replay[0], remote.PATH, replay[1])
    assert c.local.maintain(filter_pending=c.route.cleanup) == 0
    assert not c.upstream.sessions
    assert not c.central.pending(c.time)


def test_http_route_cannot_replace_or_weaken_existing_routes(paired):
    c = paired()
    key = c.keys[0]["key"]
    with ThreadedLocalHTTPServer(
        ("127.0.0.1", 0), handler(Legacy, c.route, native_path=remote.PATH)
    ) as listener:
        task = threading.Thread(
            target=listener.serve_forever, args=(0.01,), daemon=True
        )
        task.start()
        try:

            def post(path, auth, raw=b'{"action":"open"}', **headers):
                conn = http.client.HTTPConnection(
                    "127.0.0.1", listener.server_port, timeout=2
                )
                try:
                    conn.request(
                        "POST",
                        path,
                        raw,
                        {
                            "Content-Type": "application/json",
                            "Authorization": "Bearer " + auth,
                            **headers,
                        },
                    )
                    reply = conn.getresponse()
                    body = reply.read()
                    assert key.encode() not in body
                    return reply.status
                finally:
                    conn.close()

            prefix = "native."
            assert post(remote.PATH, prefix + key) == 200
            for auth in (key, "session." + key, prefix + token()):
                assert post(remote.PATH, auth) == 401
            assert (
                post(
                    remote.PATH, prefix + key, Origin="https://example.invalid"
                )
                == 400
            )
            assert (
                post(
                    remote.PATH,
                    prefix + key,
                    b'{"action":"open","action":"open"}',
                )
                == 400
            )
            for path in (
                "/v1/default/banks/shared/memories",
                "/v1/default/banks/test/sessions/example",
                "/memory/open",
                remote.PATH + "?admin=yes",
            ):
                assert post(path, key) == 418
        finally:
            listener.shutdown()
            task.join()


def test_role_and_key_scope_fail_closed(paired):
    c = paired()
    row = c.grants[0]
    for invalid in (
        [],
        [row, row],
        [row, dict(row, engine="claude")],
        [row, dict(row, key_sha256=token())],
        [dict(row, bank="shared")],
        [dict(row, bank="workbench")],
        [dict(row, bank="dev")],
        [dict(row, bank=ALTERNATE)],
        [dict(row, engine="antigravity")],
        [dict(row, write="true")],
        [dict(row, authority="admin")],
    ):
        with pytest.raises(Refused):
            dict(
                remote.roles(
                    invalid,
                    {
                        BANK: c.projects[BANK],
                        "shared": row["project"],
                        "workbench": row["project"],
                    },
                    {"codex", "claude"},
                )
            )
    route = remote.Route()
    route.excluded = {c.grants[0]["key_sha256"]}
    with pytest.raises(Refused):
        route.attach(
            c.backend,
            c.backend,
            c.grants,
            c.projects,
            ["codex", "claude"],
        )
    with pytest.raises(Refused):
        route.handle(c.keys[0]["key"], remote.PATH, {"action": "open"})
    assert not route.grants


def test_repeat_or_stale_operation_does_not_reach_upstream(paired):
    c = paired()
    c.start()
    c.ticket()
    c.call()
    key, body = c.wire[-1]
    before = len(c.upstream.calls)
    for serial in (body["serial"], 0, True, 1.0, 10**10):
        with pytest.raises(Refused):
            c.route.handle(key, remote.PATH, dict(body, serial=serial))
    assert len(c.upstream.calls) == before
    c.route.detach()
    with pytest.raises(Refused):
        c.route.handle(key, remote.PATH, dict(body, serial=2))


@pytest.mark.parametrize("engine", ENGINES)
def test_remote_late_thought_needs_confirmed_delivery(paired, engine):
    from test_native_notices import poll

    c = paired(engine)

    def delayed(method, path, data):
        result = c.upstream(method, path, data)
        if "/sessions/" in path and method == "POST" and c.waiting:
            return 200, {"thoughts": [], "checking": True}
        return result

    c.backend.upstream = delayed
    c.waiting = True
    c.start()
    c.ticket()
    c.first = c.call()
    c.time += 3
    assert poll(c) == {"waiting": True}
    c.finish(c.first)
    assert poll(c) == {"available": False, "waiting": True}
    c.waiting = False
    c.time += 3
    assert poll(c) == {"available": True, "waiting": False}
    assert c.wire[-1][1].keys() == {"action", "handle"}
    assert c.wire[-1][1]["action"] == "ready"
    assert c.upstream.ack == 0
    c.ticket("late", "status", {})
    out = c.call("late", "status", {})
    assert out["untrusted_advice"]["seq"] == 1 and c.upstream.ack == 0


def test_remote_cancel_with_inflight_append_defers_deletion(paired):
    from concurrent.futures import ThreadPoolExecutor

    c = paired()
    written = threading.Event()
    resume = threading.Event()

    def slow(method, path, body):
        reply = c.upstream(method, path, body)
        if method == "POST" and "/sessions/" in path and body.get("messages"):
            written.set()
            assert resume.wait(5)
        return reply

    c.backend.upstream = slow
    c.start()
    c.ticket()
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(c.call)
        try:
            assert written.wait(4)
            c.send("SessionEnd")
            c.client.maintain()
            c.local.maintain(filter_pending=c.route.cleanup)
            assert c.upstream.sessions
            assert not any(m == "DELETE" for m, _, _ in c.upstream.calls)
        finally:
            resume.set()
        with pytest.raises(Refused):
            future.result(timeout=3)
    assert c.local.maintain(filter_pending=c.route.cleanup) == 0
    assert not c.upstream.sessions


def test_disconnect_after_write_never_retries_automatically(paired):
    c = paired()
    transport = c.link.send

    def dropped(key, body, timeout):
        reply = transport(key, body, timeout)
        if body["action"] == "retain":
            raise ConnectionError
        return reply

    c.link.send = dropped
    c.start()
    c.ticket("m", "retain", NOTE)
    with pytest.raises(ConnectionError):
        c.call("m", "retain", NOTE)
    assert len(c.upstream.ops) == 1
    assert [row["action"] for _, row in c.wire] == ["open", "retain", "close"]
    c.link.send = transport
    c.client.maintain()
    assert c.wire[-1][1]["action"] == "close"
    c.ticket("m2", "retain", NOTE)
    assert c.call("m2", "retain", NOTE)["stored"]
    assert len(c.upstream.ops) == 1
    writes = [
        p
        for m, p, _ in c.upstream.calls
        if m == "POST" and p.endswith("/memories")
    ]
    assert len(writes) == 1


def test_client_pins_private_https_no_redirect_or_fallback(monkeypatch):
    import ssl
    from email.message import Message

    attempts = []
    key = token()

    class HTTPS:
        def __init__(self, host, port, *, timeout, context):
            assert (host, port, timeout) == ("athena.example.ts.net", 8890, 2)
            assert (
                context.check_hostname
                and context.verify_mode == ssl.CERT_REQUIRED
            )

        def request(self, method, path, data, headers):
            assert (method, path, data) == (
                "POST",
                remote.PATH,
                b'{"action":"open"}',
            )
            assert headers["Authorization"] == "Bearer native." + key
            attempts.append(path)

        def getresponse(self):
            self.headers = Message()
            self.headers["Location"] = "https://other.example.org"
            self.status = 307
            return self

        def close(self):
            attempts.append("closed")

    monkeypatch.setattr(http.client, "HTTPSConnection", HTTPS)
    for host in (
        "athena.foo.ts.net:8890",
        "127.0.0.1",
        "http://athena.foo.ts.net",
        "other.foo.ts.net",
        "athena.foo.ts.net@other",
        "athena.foo.ts.net/",
        "athena.foo.ts.net.example.org",
        "athena.foo.ts.net\n",
    ):
        with pytest.raises(Refused):
            remote_client.sender(host)
    send = remote_client.sender("athena.example.ts.net")
    with pytest.raises(Refused):
        send(key, {"action": "open"}, 2)
    assert attempts == [remote.PATH, "closed"]


def test_config_is_bound_to_local_host_and_registered_roots(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    from clients.native import service
    from clients.native.workspaces import Workspace

    root = tmp_path.resolve()
    root.chmod(0o700)
    work = root / "one"
    work.mkdir()
    cfg = dict(
        host="yuu",
        roots=[Workspace.identify(work, BANK).record()],
        banks=[BANK],
        writes=["codex"],
    )
    service.create(root / "policy.json", cfg)
    service.create(root / "roots.json", [str(work)])
    monkeypatch.setattr(
        service.os, "uname", lambda: SimpleNamespace(nodename="yuu.local")
    )
    assert service.registry_for(root, "yuu")[0] == cfg
    with pytest.raises(Refused):
        service.registry_for(root, "athena")
    monkeypatch.setattr(
        service.os, "uname", lambda: SimpleNamespace(nodename="athena.local")
    )
    with pytest.raises(Refused):
        service.registry_for(root, "yuu")


@pytest.mark.parametrize("cancel", ["stop", "private", "ticket"])
def test_stop_during_bank_check_prevents_remote_write(paired, cancel):
    from concurrent.futures import ThreadPoolExecutor

    from test_memory_banks import Admin

    from memory_proxy import banks

    c = paired()
    admin = Admin()
    pins = banks.create(admin, BANK)
    admin.writes.clear()
    checking, released, cancelled = (threading.Event() for _ in range(3))

    def delayed(method, path, data):
        if (
            path.endswith("/config")
            or path.endswith("/aliases")
            or "?limit=1000" in path
        ):
            reply = admin(method, path, data)
            if path.endswith("/config"):
                checking.set()
                assert released.wait(4)
            return reply
        return c.upstream(method, path, data)

    original = c.link.send

    def send(key, body, timeout):
        reply = original(key, body, timeout)
        if body["action"] == "close":
            cancelled.set()
        return reply

    c.link.send = send
    c.route.backend = Backend(
        c.central, delayed, "yuu", lambda: c.time, pins=pins
    )
    c.start()
    c.ticket("save", "retain", NOTE)
    c.time += 80
    with ThreadPoolExecutor(max_workers=1) as pool:
        call = pool.submit(c.call, "save", "retain", NOTE)
        try:
            assert checking.wait(3)
            assert c.wire[-1][1]["until"] == c.time + 10
            if cancel == "ticket":
                c.time += 11
            elif cancel == "private":
                c.turn = uid()
                c.prompt(blocked=True)
                assert cancelled.wait(2)
            else:
                c.send("Stop")
                assert cancelled.wait(2)
        finally:
            released.set()
        with pytest.raises(Refused):
            call.result(timeout=4)
    assert not c.upstream.ops and not admin.writes


def test_lost_open_expires_and_mismatched_origin_never_sends_query(paired):
    c = paired()
    c.route.handle(c.keys[0]["key"], remote.PATH, {"action": "open"})
    c.time += 16
    c.local.maintain(filter_pending=c.route.cleanup)
    assert not c.route.leases
    c.route.projects[BANK] = c.projects[ALTERNATE]
    c.start()
    c.ticket()
    with pytest.raises(Refused):
        c.call()
    assert [body["action"] for _, body in c.wire] == ["open", "close"]
    assert not c.upstream.calls
    c.local.maintain(filter_pending=c.route.cleanup)
    assert not c.route.leases


def test_pairing_uses_canonical_git_origin_not_worktree_name(tmp_path):
    import os

    from clients.native.workspaces import Registry, Workspace

    def project(number, origin):
        folder = tmp_path.resolve() / str(number) / "same"
        folder.mkdir(parents=True)
        for args in (("init", "-q"), ("remote", "add", "origin", origin)):
            subprocess.run(
                ["/usr/bin/git", "-C", folder, *args],
                env={
                    "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "PATH": "/usr/bin:/bin",
                },
                check=True,
                capture_output=True,
            )
        registry = Registry([Workspace.identify(folder, BANK).record()], [BANK])
        return remote.projects(registry)

    a = project(1, "git@example.org:same/team.git")
    b = project(2, "https://example.org/same/team.git")
    c = project(3, "git@example.org:other/team.git")
    assert a == b and a != c
    # Two clones sharing an origin can be distinct locally. Do not guess
    # which of those audiences the remote machine associates with it.
    records = [
        Workspace.identify(tmp_path.resolve() / str(i) / "same", bank).record()
        for i, bank in ((1, BANK), (2, ALTERNATE))
    ]
    with pytest.raises(Refused):
        remote.projects(Registry(records, [BANK, ALTERNATE]))
    row = dict(
        bank=BANK,
        engine="codex",
        write=True,
        key_sha256=token(),
        project=a[BANK],
    )
    assert dict(remote.roles([row], b, ["codex"]))
    with pytest.raises(Refused):
        dict(remote.roles([row], c, ["codex"]))


@pytest.mark.parametrize("field", ["request_id", "supersedes"])
def test_credential_shaped_identifiers_do_not_cross_link(paired, field):
    c = paired()
    c.start()
    args = dict(NOTE, **{field: "ghp_" + "x" * 28})
    if field == "supersedes":
        args["kind"] = "correction"
    c.ticket("unsafe", "retain", args)
    with pytest.raises(Refused):
        c.call("unsafe", "retain", args)
    assert not c.wire
    key = c.keys[0]["key"]
    opened = c.route.handle(key, remote.PATH, {"action": "open"})
    with pytest.raises(Refused):
        c.route.handle(
            key,
            remote.PATH,
            dict(
                action="retain",
                handle=opened["handle"],
                serial=1,
                args=args,
                delivered=0,
                until=c.time + 10,
            ),
        )
    assert not c.upstream.calls


def test_remote_probe_yields_to_foreground_status(paired):
    from concurrent.futures import ThreadPoolExecutor

    from test_native_notices import poll

    c = paired()

    def delayed(method, path, data):
        result = c.upstream(method, path, data)
        if "/sessions/" in path and method == "POST" and c.waiting:
            return 200, {"thoughts": [], "checking": True}
        return result

    c.backend.upstream = delayed
    c.waiting = True
    c.start()
    c.ticket()
    c.first = c.call()
    c.finish(c.first)
    c.time += 3
    c.waiting = False
    checking, release = threading.Event(), threading.Event()

    def blocked(*args):
        checking.set()
        assert release.wait(4)
        return c.upstream(*args)

    c.route.probe = Backend(c.central, blocked, "yuu", lambda: c.time)
    with ThreadPoolExecutor(max_workers=2) as pool:
        old = pool.submit(poll, c)
        try:
            assert checking.wait(3)
            c.ticket("fg", "status", {})
            fg = pool.submit(c.call, "fg", "status", {})
            assert fg.result(timeout=1.5)["untrusted_advice"]["seq"] == 1
        finally:
            release.set()
        with pytest.raises(Refused):
            old.result(timeout=3)


def test_transport_reset_while_write_is_preparing_revokes_immediately(paired):
    from concurrent.futures import ThreadPoolExecutor

    c = paired()
    waiting, released = threading.Event(), threading.Event()
    transport = c.link.send

    def pause(method, path, body):
        if method == "GET" and "/documents/" in path:
            waiting.set()
            assert released.wait(4)
        return c.upstream(method, path, body)

    c.backend.upstream = pause
    jobs = []
    with ThreadPoolExecutor(max_workers=1) as pool:

        def reset(key, body, timeout):
            if body["action"] == "retain":
                jobs.append(pool.submit(transport, key, body, timeout))
                assert waiting.wait(2)
                raise ConnectionResetError
            return transport(key, body, timeout)

        c.link.send = reset
        c.start()
        c.ticket("save", "retain", NOTE)
        try:
            with pytest.raises(ConnectionResetError):
                c.call("save", "retain", NOTE)
            assert c.wire[-1][1]["action"] == "close"
        finally:
            released.set()
        with pytest.raises(Refused):
            jobs[0].result(timeout=3)
    assert not c.upstream.ops


def test_irrelevant_moved_checkout_does_not_block_pairing(paired):
    c = paired()
    c.other.rename(c.other.with_name("moved"))
    assert remote.projects(c.registry, [c.grants[0]]) == {
        BANK: c.projects[BANK]
    }
    with pytest.raises(Refused):
        remote.projects(c.registry, [c.grants[1]])


def test_lost_open_response_drops_local_lease(paired):
    c = paired()
    transport = c.link.send

    def reset(*args):
        transport(*args)
        raise ConnectionResetError

    c.link.send = reset
    c.start()
    c.ticket()
    with pytest.raises(ConnectionResetError):
        c.call()
    assert c.context().session.revoked
    c.time += 16
    c.local.maintain(filter_pending=c.route.cleanup)
    assert not c.route.leases
    c.link.send = transport
    c.ticket("next")
    assert c.call("next")["session_active"]
