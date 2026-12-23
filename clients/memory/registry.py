"""Resolve an enrolled root before launching a model or asking for memory."""

import os
import platform
import re
import stat
import tomllib
from dataclasses import dataclass
from hashlib import file_digest
from pathlib import Path
from urllib.parse import urlsplit

from memory_proxy.guards import (
    BANK,
    LABEL,
    TOKEN,
    checked,
    fields,
    require,
)
from memory_proxy.roots import canonical, git


def private(path):
    path = Path(path)
    info = path.lstat()
    require(
        path.is_absolute()
        and path.resolve() == path
        and stat.S_ISREG(info.st_mode)
        and info.st_nlink == 1
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o077
        and path.parent.stat().st_uid == os.geteuid()
        and not path.parent.stat().st_mode & 0o077
    )
    return path


def endpoint(url, suffix):
    require(
        isinstance(url, str)
        and url.isascii()
        and all(33 <= ord(c) <= 126 for c in url)
    )
    parts = urlsplit(url)
    require(
        parts.hostname
        and parts.port
        and not parts.username
        and not parts.password
        and not parts.query
        and not parts.fragment
        and parts.path == suffix
        and "@" not in parts.netloc
        and re.fullmatch(r"[a-zA-Z0-9.-]+:[0-9]+", parts.netloc)
        and (
            parts.scheme == "https"
            or (parts.scheme == "http" and parts.hostname == "127.0.0.1")
        )
    )
    return url


@dataclass(frozen=True)
class Registration:
    root: Path
    origin: str
    principal: str
    host: str
    bank: str
    engine: str
    executable: Path
    pin: str
    home: Path
    profile: Path
    hub: str
    proxy: str
    hub_env: str
    issuer_env: str
    live: bool
    diagnostics: Path | None

    def verify(self):
        require(Path.cwd() == self.root == self.root.resolve(strict=True))
        require(
            self.executable.is_absolute()
            and self.executable.is_file()
            and self.executable == self.executable.resolve(strict=True)
            and os.access(self.executable, os.X_OK)
        )
        with self.executable.open("rb") as stream:
            require(file_digest(stream, "sha256").hexdigest() == self.pin)
        self.check_project()

    def check_project(self):
        require(Path.cwd() == self.root == self.root.resolve(strict=True))
        if self.origin:
            gitdir = self.root / ".git"
            require(gitdir.exists() and not gitdir.is_symlink())
            require(
                git(self.root, "rev-parse", "--show-toplevel") == str(self.root)
            )
            origin = git(
                self.root,
                "config",
                "--local",
                "--no-includes",
                "--get-all",
                "remote.origin.url",
            )
            require(canonical(origin) == self.origin)
            require(
                git(
                    self.root,
                    "config",
                    "--local",
                    "--includes",
                    "--get-all",
                    "remote.origin.url",
                )
                == origin
            )
            require(
                git(self.root, "remote", "get-url", "--all", "origin") == origin
            )
        else:
            require(
                not any(
                    os.path.lexists(d / ".git")
                    for d in (self.root, *self.root.parents)
                )
            )

    def environment(self):
        name = "CODEX_HOME" if self.engine == "codex" else "CLAUDE_CONFIG_DIR"
        return {
            "HOME": str(self.home),
            name: str(self.profile),
            "LANG": "en_US.UTF-8",
            "PATH": "/usr/bin:/bin:/usr/sbin",
        }

    def credentials(self):
        for name in (self.hub_env, self.issuer_env):
            require(re.fullmatch(r"AGENT_MEMORY_[A-Z0-9_]+", name))
        hub = os.environ.pop(self.hub_env)
        issuer = os.environ.pop(self.issuer_env)
        require(hub != issuer)
        return checked(hub, TOKEN), checked(issuer, TOKEN)


def read(path, engine, mode):
    path = private(path)
    config = tomllib.loads(path.read_text())
    fields(config, "host", "hub", "proxy", "engine", "context")
    host = checked(config["host"], LABEL)
    require(host == platform.node().partition(".")[0].lower())
    require(engine in ("codex", "claude"))
    entry = config["engine"][engine]
    fields(entry, "executable", "sha256", "hub_env")
    roots = [Path(r["root"]) for r in config["context"]]
    reserved = []
    purposes = {}
    owners = {}
    for item in config["context"]:
        fields(
            item,
            "root",
            "origin",
            "engine",
            "principal",
            "bank",
            "issuer_env",
            "live",
            "diagnostics",
            "home",
            "profile",
        )
        require(not item["origin"] or item["bank"].startswith("project-"))
        here = Path(item["root"])
        require(
            here.is_absolute()
            and here.is_dir()
            and here.resolve() == here
            and not path.is_relative_to(here)
        )
        purpose = item["bank"], item["origin"]
        require(purposes.setdefault(here, purpose) == purpose)
        if item["bank"].startswith("project-"):
            owner = item["origin"] or str(here)
            require(owners.setdefault(item["bank"], owner) == owner)
        require(
            not any(
                here != other and here.is_relative_to(other) for other in roots
            )
        )
        if item["diagnostics"]:
            log = Path(item["diagnostics"])
            require(
                log.is_absolute()
                and log.resolve() == log
                and not any(
                    log.is_relative_to(r) or r.is_relative_to(log)
                    for r in roots
                )
            )
        for name in ("home", "profile"):
            path_value = Path(item[name])
            require(
                path_value.is_absolute()
                and path_value.is_dir()
                and path_value.resolve() == path_value
                and path_value.stat().st_uid == os.geteuid()
                and not path_value.stat().st_mode & 0o077
            )
            require(
                not any(
                    path_value.is_relative_to(other)
                    or other.is_relative_to(path_value)
                    for other in [*reserved, *roots, path]
                )
            )
            reserved.append(path_value)
    (row,) = [
        r
        for r in config["context"]
        if Path(r["root"]) == Path.cwd() and r["engine"] == engine
    ]
    require(
        len({r["issuer_env"] for r in config["context"]})
        == len(config["context"])
    )
    names = (entry["hub_env"], row["issuer_env"])
    require(
        names[0] != names[1]
        and all(
            re.fullmatch(r"AGENT_MEMORY_[A-Z0-9_]+", name) for name in names
        )
    )
    bank = checked(row["bank"], BANK)
    require(mode == ("project" if bank.startswith("project-") else bank))
    root = Path(row["root"])
    require(type(row["live"]) is bool and not path.is_relative_to(root))
    diagnostics = Path(row["diagnostics"]) if row["diagnostics"] else None
    if diagnostics:
        require(
            diagnostics.is_absolute()
            and not diagnostics.is_relative_to(root)
            and host in ("athena", "yuu")
        )
    registration = Registration(
        root,
        row["origin"],
        checked(row["principal"], LABEL),
        host,
        bank,
        engine,
        Path(entry["executable"]),
        checked(entry["sha256"], TOKEN),
        Path(row["home"]),
        Path(row["profile"]),
        endpoint(config["hub"], "/mcp"),
        endpoint(config["proxy"], ""),
        entry["hub_env"],
        row["issuer_env"],
        row["live"],
        diagnostics,
    )
    registration.verify()
    return registration
