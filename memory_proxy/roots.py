"""Shared canonical remote and local Git queries."""

import os
import re
import subprocess

from .guards import require


def canonical(remote):
    """Allow default SSH/HTTPS only. Preserve case, owner and nested groups."""
    match = re.fullmatch(
        r"(?:git@([A-Za-z0-9.-]+):|ssh://git@([A-Za-z0-9.-]+)/"
        r"|https://([A-Za-z0-9.-]+)/)"
        r"([a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)+)/?",
        remote,
    )
    require(match)
    host = (match[1] or match[2] or match[3]).lower()
    require(
        all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", p)
            for p in host.split(".")
        )
    )
    path = match[4].removesuffix(".git")
    require(not set(path.split("/")) & {"", ".", ".."})
    return host + "/" + path


def git(root, *args):
    env = {
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "PATH": "/usr/bin:/bin",
    }
    result = subprocess.run(
        ["/usr/bin/git", "--no-pager", "-C", str(root), *args],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=5,
    )
    (line,) = result.stdout.splitlines()
    return line
