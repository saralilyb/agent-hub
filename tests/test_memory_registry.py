"""Enrollment and offline setup. All paths and Git configs are temporary."""

import hashlib
import json
import os
import platform
import subprocess
import sys
from pathlib import Path

import pytest

from clients.memory import registry
from memory_proxy.guards import Refused

ENTRY = Path(__file__).resolve().parents[1] / "agent_memory.py"


@pytest.mark.parametrize(
    "url",
    [
        "git@EXAMPLE.Com:org/team/Repo.git",
        "ssh://git@example.com/org/team/Repo",
        "https://example.com/org/team/Repo.git/",
    ],
)
def test_nested_canonical(url):
    assert registry.canonical(url) == "example.com/org/team/Repo"


@pytest.mark.parametrize(
    "url",
    [
        "https://untrusted@example.com/x/y",
        "https://example.com/a/../b",
        "/opt/other",
        "file:///foo",
        "https://example.com/a/repo.git?ok",
        "ssh://git@example.com:22/a/b",
        "git@example.com/x/y",
        "https://example.com/a",
        "https://example.com/a%2fb/c",
        "https://example.com./a/b",
    ],
)
def test_ambiguous_or_untrusted_origin(url):
    with pytest.raises(Refused):
        registry.canonical(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.1:1234",
        "https://a:b@server:1234",
        "https://server:1234/more",
        "https://server:1234#x",
        "https://server:1234?credential=h",
        "http://localhost:9842",
        "https://bad\nhost:4444",
    ],
)
def test_disallowed_endpoint(url):
    with pytest.raises(Refused):
        registry.endpoint(url, "")


@pytest.fixture
def site(tmp_path, monkeypatch):
    base = tmp_path.resolve()
    folder = base / "project"
    folder.mkdir()
    monkeypatch.chdir(folder)
    config = base / ".config" / "agent-hub"
    config.mkdir(parents=True, mode=0o700)
    exe = Path(sys.executable).resolve()
    registry_path = config / "memory.toml"
    for sub in ("home", "profile", "spare", "spare-profile"):
        (base / sub).mkdir(mode=0o700)
    with exe.open("rb") as stream:
        pin = hashlib.file_digest(stream, "sha256").hexdigest()
    registry_path.write_text(f"""
host = {json.dumps(platform.node().split(".")[0].lower())}
hub = "http://127.0.0.1:9700/mcp"
proxy = "http://127.0.0.1:9701"
[engine.codex]
executable = "{exe}"
sha256 = "{pin}"
hub_env = "AGENT_MEMORY_CODEX"
[[context]]
root = "{folder}"
origin = ""
engine = "codex"
principal = "codex-test"
bank = "project-cedar"
home = "{base}/home"
profile = "{base}/profile"
issuer_env = "AGENT_MEMORY_ISSUER"
live = true
diagnostics = ""
""")
    registry_path.chmod(0o600)
    return registry_path


def test_registry_and_secret_handling(site, monkeypatch):
    reg = registry.read(site, "codex", "project")
    assert reg.live and reg.bank == "project-cedar"
    with pytest.raises(Refused):
        registry.read(site, "codex", "shared")
    monkeypatch.setenv(reg.hub_env, "1" * 64)
    monkeypatch.setenv(reg.issuer_env, "2" * 64)
    assert reg.credentials() == ("1" * 64, "2" * 64)
    assert not set(reg.environment()) & {reg.hub_env, reg.issuer_env}
    assert reg.hub_env not in os.environ and reg.issuer_env not in os.environ
    site.chmod(0o644)
    with pytest.raises(Refused):
        registry.read(site, "codex", "project")
    (Path.cwd() / ".git").mkdir()
    with pytest.raises(Refused):
        reg.check_project()


def test_no_profile_reuse_across_banks(site):
    text = site.read_text()
    new = (
        ("[[context]]" + text.split("[[context]]")[1])
        .replace("project-cedar", "project-quartz")
        .replace('/project"', '/second"')
    )
    site.write_text(text + new.replace("_ISSUER", "_NEW_ISSUER"))
    with pytest.raises(Refused):
        registry.read(site, "codex", "project")


def test_only_registered_mode_and_location(site, monkeypatch):
    site.write_text(site.read_text().replace("project-cedar", "workbench"))
    reg = registry.read(site, "codex", "workbench")
    with pytest.raises(Refused):
        registry.read(site, "codex", "project")
    child = Path.cwd() / "subdir"
    child.mkdir()
    monkeypatch.chdir(child)
    with pytest.raises(Refused):
        reg.check_project()


def test_git_origin_and_redirect(site):
    def git(*args):
        subprocess.run(
            ["/usr/bin/git", *args],
            check=True,
            env={
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull,
                "PATH": "/usr/bin:/bin",
            },
            capture_output=True,
        )

    git("init", "-q")
    url = "https://example.com/team/project.git"
    git("config", "remote.origin.url", url)
    site.write_text(
        site.read_text().replace(
            'origin = ""', 'origin = "example.com/team/project"'
        )
    )
    reg = registry.read(site, "codex", "project")
    git(
        "config", "url.https://other.example/.insteadOf", "https://example.com/"
    )
    with pytest.raises(Refused):
        reg.check_project()
    git("config", "remote.origin.url", "https://example.com/team/different.git")
    with pytest.raises(Refused):
        reg.check_project()


def test_isolated_entrypoint_and_ledger(site):
    base = site.parents[2]
    for name in ("memory_proxy", "clients", "sitecustomize"):
        Path(name + ".py").write_text("raise SystemExit('UNTRUSTED IMPORT')")
    env = {
        "HOME": str(base),
        "PATH": "/usr/bin:/bin",
        "PYTHONPATH": str(Path.cwd()),
    }

    def run(*args, isolated=True):
        flags = ["-B", "-I"] if isolated else ["-B"]
        return subprocess.run(
            [sys.executable, *flags, str(ENTRY), *args],
            env=env,
            capture_output=True,
            text=True,
            timeout=12,
        )

    result = run("check", "codex")
    assert result.returncode == 0 and "project-cedar" in result.stdout
    assert "Memory notes disabled" in result.stdout
    assert "Sessions and Thoughts on" in result.stdout
    assert (
        "Sessions and Thoughts off" in run("check", "codex", "--no-live").stdout
    )
    assert (
        "may save explicit notes"
        in run("check", "codex", "--allow-notes").stdout
    )
    assert "UNTRUSTED" not in result.stderr
    assert run("run", "codex").returncode != 0  # Piped task is not a person.
    directory = base / "ledger"
    directory.mkdir(mode=0o700)
    args = ("proxy", "init-ledger", str(directory / "receipts"))
    assert run(*args).returncode == 0
    assert run(*args).returncode != 0
    env.pop("PYTHONPATH")
    assert run("check", "codex", isolated=False).returncode != 0


@pytest.mark.parametrize("problem", ["nested", "bank", "diagnostics", "valid"])
def test_same_project_across_engines(site, problem):
    text = site.read_text()
    new = (
        ("[[context]]" + text.split("[[context]]")[1])
        .replace("codex", "claude")
        .replace("_ISSUER", "_OTHER_ISSUER")
    )
    new = new.replace('/home"', '/spare"').replace(
        '/profile"', '/spare-profile"'
    )
    if problem == "nested":
        (Path.cwd() / "child").mkdir()
        new = new.replace('/project"', '/project/child"')
    elif problem == "bank":
        new = new.replace("project-cedar", "project-quartz")
    elif problem == "diagnostics":
        new = new.replace(
            'diagnostics = ""', f'diagnostics = "{Path.cwd()}/log"'
        )
    site.write_text(text + new)
    if problem == "valid":
        assert registry.read(site, "codex", "project").bank == "project-cedar"
    else:
        with pytest.raises(Refused):
            registry.read(site, "codex", "project")


def test_no_unrelated_owners_for_one_project_bank(site):
    base = site.parents[2]
    (base / "different").mkdir()
    text = site.read_text()
    alt = text.split("[[context]]")[1].replace('/project"', '/different"')
    alt = alt.replace('/home"', '/spare"').replace(
        '/profile"', '/spare-profile"'
    )
    site.write_text(
        text + "[[context]]" + alt.replace("_ISSUER", "_OTHER_ISSUER")
    )
    with pytest.raises(Refused):
        registry.read(site, "codex", "project")
