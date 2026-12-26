"""A negative HTTP canary alone cannot distinguish a detached route."""

import os
import socket
import stat
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from clients.native import service


def linked():
    return SimpleNamespace(grants={"private": "omitted"}, cleanup=None)


def stamp(home):
    sock = (home / "project.sock").lstat()
    return dict(
        pid=os.getpid(),
        device=sock.st_dev,
        inode=sock.st_ino,
        ctime_ns=sock.st_ctime_ns,
    )


def test_live_signal_follows_endpoint_and_only_describes_the_socket(
    monkeypatch,
):
    events = []

    def inspect(**kwargs):
        events.append((service.read(marker), stamp(home), marker.stat()))

    def stop(_):
        raise InterruptedError

    monkeypatch.setattr(service, "time", SimpleNamespace(sleep=stop))
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        marker = home / "paired.ready"
        old = dict(pid=1, device=2, inode=3, ctime_ns=4)
        service.create(marker, old)
        broker = SimpleNamespace(maintain=inspect)
        with pytest.raises(InterruptedError):
            service.serve_local(home, broker, None, linked())
        ((record, current, metadata),) = events
        assert record == current and record != old
        assert stat.S_IMODE(metadata.st_mode) == 0o600
        assert not marker.exists()
        assert not (home / "project.sock").exists()


@pytest.fixture
def listening():
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp).resolve()
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(home / "project.sock"))
            sock.listen()
            yield home, home / "paired.ready"


@pytest.mark.parametrize("route", [None, SimpleNamespace(grants={})])
def test_local_or_disabled_route_has_no_signal(listening, route):
    home, marker = listening
    with service.paired_ready(home, route):
        assert not marker.exists()


@pytest.mark.parametrize("scenario", ["symlink", "unrelated", "error"])
def test_unsafe_marker_or_install_error_is_nonfatal(
    listening, scenario, monkeypatch
):
    home, marker = listening
    protected = home / "unrelated"
    service.create(protected, stamp(home))
    if scenario == "symlink":
        marker.symlink_to(protected)
    if scenario == "unrelated":
        service.create(marker, {"unrelated": True})
    if scenario == "error":

        def fail(*_):
            raise OSError

        monkeypatch.setattr(service, "create", fail)
    before = sorted(home.iterdir())
    with service.paired_ready(home, linked()):
        assert sorted(home.iterdir()) == before
    assert service.read(protected) == stamp(home)
    if scenario == "symlink":
        assert marker.is_symlink()
    if scenario == "unrelated":
        assert service.read(marker) == {"unrelated": True}
    if scenario == "error":
        assert not marker.exists()


def test_shutdown_never_unlinks_a_replacement(listening):
    home, marker = listening
    with service.paired_ready(home, linked()):
        assert service.read(marker) == stamp(home)
        marker.rename(home / "aside")
        service.create(marker, {"unrelated": True})
    assert service.read(marker) == {"unrelated": True}
