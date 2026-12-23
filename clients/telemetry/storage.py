"""Optional private summary files, independent of the host trace archive."""

import json
import os
import re
import secrets
import stat
import time
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from .projection import COUNTS, validate_report

_REPORT = re.compile(r"coding-v1-([0-9]{10})-[0-9a-f]{32}\.json")
RETENTION = 30 * 86400


@contextmanager
def _private(directory):
    if (not directory.is_absolute()
            or directory.resolve(strict=True) != directory):
        raise ValueError("Use a canonical, private summaries directory")
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        owner = os.fstat(fd)
        if owner.st_uid != os.geteuid() or owner.st_mode & 0o077:
            raise PermissionError("Summaries directory must be private")
        yield fd
    finally:
        os.close(fd)


def _prune(fd, now):
    deleted = 0
    for name in os.listdir(fd):
        match = _REPORT.fullmatch(name)
        if not match or int(match[1]) > now - RETENTION:
            continue
        try:
            item = os.stat(name, dir_fd=fd, follow_symlinks=False)
            if (not stat.S_ISREG(item.st_mode) or item.st_uid != os.geteuid()
                    or item.st_nlink != 1 or item.st_mode & 0o077):
                raise PermissionError("Unexpected summary file")
            os.unlink(name, dir_fd=fd)
            deleted += 1
        except FileNotFoundError:
            continue  # A concurrent writer pruned the same entry.
    return deleted


def prune_summaries(directory: Path) -> int:
    """Also call from existing maintenance during idle periods."""
    with _private(directory) as fd:
        return _prune(fd, int(time.time()))


def _encode(data):
    return json.dumps(data, sort_keys=True).encode("ascii") + b"\n"


def save_summary(directory: Path, report: dict) -> Path:
    """Operator must verify backup exclusion and idle pruning before use."""
    data = dict(report)
    validate_report(data)
    encoded = _encode(data)
    now = int(time.time())
    name = f"coding-v1-{now}-{secrets.token_hex(16)}.json"
    with _private(directory) as fd:
        _prune(fd, now)
        flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(name, flags, 0o600, dir_fd=fd), "w+b") as file:
            file.write(encoded)
            file.flush()
            file.seek(0)
            if file.read() != encoded:
                raise OSError("Cannot verify saved summary")
    return directory / name


def _read_summary(fd, name):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as stream:
        item = os.fstat(stream.fileno())
        if (not stat.S_ISREG(item.st_mode) or item.st_uid != os.geteuid()
                or item.st_nlink != 1 or item.st_mode & 0o077
                or item.st_size > 4096):
            raise ValueError("Unexpected summary file")
        raw = stream.read(4097)
    data = json.loads(raw)
    validate_report(data)
    if raw != _encode(data):
        raise ValueError("Noncanonical summary")
    return data


def weekly_digest(directory: Path) -> dict:
    """Read only this receiver's last seven days of aggregate launch data."""
    now = int(time.time())
    labels = ("host", "engine", "launcher", "version")
    groups = {}
    invalid = 0
    with _private(directory) as fd:
        for name in os.listdir(fd):
            match = _REPORT.fullmatch(name)
            if not match or int(match[1]) <= now - 7 * 86400:
                continue
            try:
                row = _read_summary(fd, name)
                if int(match[1]) > now or row["last_seen"] > int(match[1]):
                    raise ValueError("Invalid summary time")
            except (OSError, TypeError, ValueError, RecursionError):
                invalid += 1
                continue
            key = tuple(row[k] for k in labels)
            total = groups.setdefault(key, Counter())
            total.update(launches=1, no_events=int(not row["last_seen"]),
                         no_turn=int(not row["turns"]))
            total.update({k: row[k] for k in COUNTS if k != "last_seen"})
            total["last_seen"] = max(total["last_seen"], row["last_seen"])

    sources = []
    for key, total in sorted(groups.items()):
        source = dict(zip(labels, key, strict=True)) | dict(total)
        attempts = total["batches"] + total["rejected"]
        source["rejection_rate"] = (
            total["rejected"] / attempts if attempts else None
        )
        source["duplicate_rate"] = (
            total["duplicates"] / total["received"]
            if total["received"] else None
        )
        sources.append(source)
    return {"days": 7, "invalid": invalid, "sources": sources}
