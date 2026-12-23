"""Exact private registry with Git origin, worktree and mount checks."""

import os
from dataclasses import dataclass
from pathlib import Path

from memory_proxy.guards import BANK, checked, fields, require
from memory_proxy.roots import canonical, git

DOTFILES = "ssh://gothub/dotfiles.git"
DOTFILES_YUU = "ssh://sara@sara.gothub.org:2238/dotfiles.git"
GOTSYS = "ssh://sara@sara.gothub.org:2238/gotsys.git"


def project_origin(remote):
    """Only these exact flat URLs are approved for native use."""
    if remote in (DOTFILES, DOTFILES_YUU, GOTSYS):
        return remote
    return canonical(remote)


def git_marker(folder):
    """A denied metadata check cannot certify a non-repository."""
    try:
        (folder / ".git").lstat()
    except FileNotFoundError:
        return False
    return True


@dataclass(frozen=True)
class Directory:
    """Local, short-lived evidence from a signed Codex hook."""

    path: str
    device: int
    inode: int

    @classmethod
    def observe(cls, path):
        st = os.stat(path)
        return cls(path, st.st_dev, st.st_ino)

    def identity(self):
        return {"device": self.device, "inode": self.inode}

    def matches(self, claim):
        fields(claim, "device", "inode")
        require(all(type(n) is int and n >= 0 for n in claim.values()))
        return self.identity() == claim and self.observe(self.path) == self


@dataclass(frozen=True)
class Workspace:
    root: Path
    origin: str
    bank: str
    device: int
    inode: int
    gitdir: str

    @classmethod
    def identify(cls, path, bank):
        root = Path(path)
        require(
            root.is_absolute()
            and root.is_dir()
            and str(root.resolve(strict=True)) == str(path)
            and root.stat().st_uid == os.geteuid()
            and not root.stat().st_mode & 0o022
        )
        require(checked(bank, BANK).startswith("project-"))
        gitdir = root / ".git"
        if git_marker(root):
            require(not gitdir.is_symlink())
            require(git(root, "rev-parse", "--show-toplevel") == str(root))
            common = Path(
                git(
                    root,
                    "rev-parse",
                    "--path-format=absolute",
                    "--git-common-dir",
                )
            )
            require(common.resolve(strict=True) == common)
            remote = git(
                root,
                "config",
                "--local",
                "--no-includes",
                "--get-all",
                "remote.origin.url",
            )
            require(
                git(
                    root,
                    "config",
                    "--local",
                    "--includes",
                    "--get-all",
                    "remote.origin.url",
                )
                == remote
            )
            require(git(root, "remote", "get-url", "--all", "origin") == remote)
            # Keep the exact flat URL pinned locally, even across Macs.
            origin = project_origin(remote)
            directory = str(common)
        else:
            require(not any(git_marker(p) for p in root.parents))
            origin = directory = ""
        st = root.stat()
        return cls(root, origin, bank, st.st_dev, st.st_ino, directory)

    def record(self):
        return dict(vars(self), root=str(self.root))

    def verify(self):
        require(self.identify(self.root, self.bank) == self)


class Registry:
    def __init__(self, records, banks):
        self.entries = {}
        self.physical = set()
        audiences = {}
        checkouts = {}
        require(isinstance(records, list) and records)
        for record in records:
            fields(record, *Workspace.__annotations__)
            item = Workspace(**dict(record, root=Path(record["root"])))
            root = item.root
            location = item.device, item.inode
            require(
                root.is_absolute()
                and ".." not in root.parts
                and root not in self.entries
                and location not in self.physical
                and item.bank in banks
                and checked(item.bank, BANK).startswith("project-")
            )
            # Only separately pinned Git roots can split an enrolled tree.
            for parent, space in self.entries.items():
                if root.is_relative_to(parent):
                    require(item.origin and item.gitdir)
                if parent.is_relative_to(root):
                    require(space.origin and space.gitdir)
            key = item.origin or str(root)
            require(audiences.setdefault(item.bank, key) == key)
            common = item.gitdir if item.origin else str(root)
            require(checkouts.setdefault(common, item.bank) == item.bank)
            self.entries[root] = item
            self.physical.add(location)
        self.by_depth = sorted(
            self.entries, key=lambda path: len(path.parts), reverse=True
        )

    def unfiled_identity(self):
        """Only the unfiled root, its date and conversation directories.

        Inspect numeric directory identities without listing any names.
        Inspect Git markers only after a positive root match. Calls still
        need the exact path witnessed by both signed hooks on this thread.
        """
        (root,) = (
            item
            for item in self.entries.values()
            if item.bank == "project-unfiled" and not item.origin
        )
        root.verify()
        below = []
        current = Path(".")
        for _ in range(3):
            here = Directory.observe(str(current))
            physical = here.device, here.inode
            if physical == (root.device, root.inode):
                require(not any(git_marker(p) for p in below))
                return Directory.observe(".").identity()
            require(physical not in self.physical)
            below.append(current)
            current /= ".."
        return ""

    def lookup(self, name):
        path = Path(name)
        require(path.is_absolute() and ".." not in path.parts)
        # Never fall through to a broader bank if this pin goes stale.
        for root in self.by_depth:
            if path.is_relative_to(root):
                require(
                    path.is_dir() and str(path.resolve(strict=True)) == name
                )
                while path != root:
                    require(not git_marker(path))
                    # A renamed registered directory must not inherit its
                    # parent's bank even if its Git marker is also gone.
                    st = path.stat()
                    require((st.st_dev, st.st_ino) not in self.physical)
                    path = path.parent
                return self.entries[root]
        require(False)
