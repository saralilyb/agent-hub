"""Exact private registry with Git origin, worktree and mount checks."""

import os
from dataclasses import dataclass
from pathlib import Path

from memory_proxy.guards import BANK, checked, fields, require
from memory_proxy.roots import canonical, git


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
        if os.path.lexists(gitdir):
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
            # Preserve the managed flat alias exactly, without broadening
            # accepted origins for any other project or the CLI launcher.
            origin = (
                remote
                if remote == "ssh://gothub/dotfiles.git"
                else canonical(remote)
            )
            directory = str(common)
        else:
            require(not any(os.path.lexists(p / ".git") for p in root.parents))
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
        audiences = {}
        require(isinstance(records, list) and records)
        for record in records:
            fields(record, *Workspace.__annotations__)
            item = Workspace(**dict(record, root=Path(record["root"])))
            root = item.root
            require(
                root.is_absolute()
                and ".." not in root.parts
                and root not in self.entries
                and item.bank in banks
                and checked(item.bank, BANK).startswith("project-")
                and not any(
                    p.is_relative_to(root) or root.is_relative_to(p)
                    for p in self.entries
                )
            )
            key = (item.origin, item.gitdir) if item.origin else str(root)
            require(audiences.setdefault(item.bank, key) == key)
            require(len(audiences) == len(set(audiences.values())))
            self.entries[root] = item

    def lookup(self, name):
        path = Path(name)
        require(path.is_absolute() and ".." not in path.parts)
        for root, item in self.entries.items():
            if path.is_relative_to(root):
                require(
                    path.is_dir() and str(path.resolve(strict=True)) == name
                )
                while path != root:
                    require(not os.path.lexists(path / ".git"))
                    path = path.parent
                return item
        require(False)
