"""Content-free receipts separate from the Hindsight backup domain."""

import fcntl
import os
import sqlite3
import stat
import threading
from contextlib import contextmanager
from pathlib import Path

from .guards import require

SCHEMA = """
CREATE TABLE IF NOT EXISTS session (
    id TEXT PRIMARY KEY,
    thread_hash TEXT NOT NULL UNIQUE,
    bank TEXT NOT NULL,
    expires INTEGER NOT NULL,
    sent INTEGER NOT NULL DEFAULT 0,
    uncertain INTEGER NOT NULL DEFAULT 0,
    revoked INTEGER NOT NULL DEFAULT 0,
    deleted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS note (
    id TEXT PRIMARY KEY,
    author TEXT NOT NULL,
    body_hash TEXT NOT NULL,
    created INTEGER NOT NULL,
    accepted INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS by_author ON note(author, created);
CREATE TABLE IF NOT EXISTS revision (
    bank TEXT NOT NULL,
    prior_hash TEXT NOT NULL,
    new_id TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    PRIMARY KEY (bank,prior_hash,new_id)
);
PRAGMA user_version=1;
"""


class Ledger:
    """One gateway process. A restart cancels every outstanding grant."""

    def __init__(self, path, *, create=False):
        path = Path(path)
        directory = path.parent.stat()
        require(
            path.is_absolute()
            and path.resolve() == path
            and directory.st_uid == os.geteuid()
            and not directory.st_mode & 0o077
        )
        flags = os.O_RDWR | os.O_NOFOLLOW
        if create:
            flags |= os.O_CREAT | os.O_EXCL
        # macOS maps flock and SQLite's byte-range locks into the same
        # namespace. Keep the process lock on a dedicated sibling file.
        fd = os.open(
            path.with_name(path.name + ".lock"),
            os.O_RDWR | os.O_NOFOLLOW | os.O_CREAT,
            0o600,
        )
        self.db = None
        self.lock = threading.Lock()
        self.fd = fd
        try:
            info = os.fstat(fd)
            require(
                stat.S_ISREG(info.st_mode)
                and info.st_nlink == 1
                and info.st_uid == os.geteuid()
                and not info.st_mode & 0o077
            )
            # The recovery tool must never cancel a live proxy's grants.
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            database_fd = os.open(path, flags, 0o600)
            try:
                info = os.fstat(database_fd)
                require(
                    stat.S_ISREG(info.st_mode)
                    and info.st_nlink == 1
                    and info.st_uid == os.geteuid()
                    and not info.st_mode & 0o077
                )
            finally:
                os.close(database_fd)
            self.db = sqlite3.connect(path, check_same_thread=False)
            if create:
                self.db.executescript(SCHEMA)
            require(self.db.execute("PRAGMA user_version").fetchone() == (1,))
            require(
                self.db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            )
            with self.transaction() as db:
                db.execute("UPDATE session SET revoked=1 WHERE NOT revoked")
        except BaseException:
            self.close()
            raise

    def close(self):
        with self.lock:
            if self.db is not None:
                self.db.close()
                self.db = None
            if self.fd is not None:
                os.close(self.fd)
                self.fd = None

    def sent_banks(self):
        with self.transaction() as db:
            return {
                row[0]
                for row in db.execute(
                    "SELECT DISTINCT bank FROM session WHERE sent"
                )
            }

    @contextmanager
    def transaction(self):
        with self.lock, self.db as db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def open(self, sid, thread_hash, bank, expires):
        with self.transaction() as db:
            cursor = db.execute(
                "INSERT OR IGNORE INTO session(id,thread_hash,bank,expires) "
                "VALUES(?,?,?,?)",
                (sid, thread_hash, bank, expires),
            )
            require(cursor.rowcount == 1, 409)

    def mark_sent(self, sid, expected):
        # Record cleanup responsibility BEFORE a possibly ambiguous write.
        with self.transaction() as db:
            cursor = db.execute(
                "UPDATE session SET sent=1, uncertain=? "
                "WHERE id=? AND NOT revoked AND NOT uncertain",
                (expected, sid),
            )
            require(cursor.rowcount == 1)

    def confirmed(self, sid):
        with self.transaction() as db:
            db.execute("UPDATE session SET uncertain=0 WHERE id=?", (sid,))

    def uncertain(self, sid):
        with self.transaction() as db:
            (value,) = db.execute(
                "SELECT uncertain FROM session WHERE id=?",
                (sid,),
            ).fetchone()
            return value

    def revoke(self, sid):
        with self.transaction() as db:
            db.execute("UPDATE session SET revoked=1 WHERE id=?", (sid,))

    def pending(self, now, restore=False):
        with self.transaction() as db:
            db.execute("UPDATE session SET revoked=1 WHERE expires<=?", (now,))
            if restore:
                db.execute("UPDATE session SET deleted=0 WHERE sent")
            return db.execute(
                "SELECT id,bank FROM session WHERE sent AND revoked "
                "AND NOT deleted",
            ).fetchall()

    def deleted(self, sid):
        with self.transaction() as db:
            db.execute(
                "UPDATE session SET deleted=1,uncertain=0 "
                "WHERE id=? AND revoked",
                (sid,),
            )

    def reserve(
        self,
        op,
        author,
        body_hash,
        now,
        limit,
        *,
        check_only=False,
        pending=None,
    ):
        """A preflight can check quota and conflicts but never claim a write."""
        with self.transaction() as db:
            row = db.execute(
                "SELECT body_hash,accepted FROM note WHERE id=?",
                (op,),
            ).fetchone()
            if row:
                require(row[0] == body_hash, 409)
                return "accepted" if row[1] else "uncertain"
            (count,) = db.execute(
                "SELECT COUNT(*) FROM note WHERE author=? AND created>?",
                (author, now - 3600),
            ).fetchone()
            require(count < limit, 429)
            if check_only:
                return "available"
            db.execute(
                "INSERT INTO note(id,author,body_hash,created) VALUES(?,?,?,?)",
                (op, author, body_hash, now),
            )
            if pending:
                # A correction must suppress stale advice in the same
                # transaction that prevents a second submission.
                db.execute(
                    "INSERT INTO revision VALUES(?,?,?,'') "
                    "ON CONFLICT(bank,prior_hash,new_id) DO NOTHING",
                    pending,
                )
            return "new"

    def accepted(self, op):
        with self.transaction() as db:
            db.execute("UPDATE note SET accepted=1 WHERE id=?", (op,))

    def revision(self, bank, prior_hash, new_id, content_hash):
        with self.transaction() as db:
            db.execute(
                "INSERT INTO revision VALUES(?,?,?,?) "
                "ON CONFLICT(bank,prior_hash,new_id) DO UPDATE SET "
                "content_hash=excluded.content_hash "
                "WHERE revision.content_hash=''",
                (bank, prior_hash, new_id, content_hash),
            )

    def corrections(self, bank, prior_hash):
        with self.transaction() as db:
            return dict(
                db.execute(
                    "SELECT new_id,content_hash FROM revision "
                    "WHERE bank=? AND prior_hash=? ORDER BY new_id",
                    (bank, prior_hash),
                )
            )
