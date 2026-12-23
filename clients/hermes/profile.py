"""Checks for a disposable, single-bank Hermes profile. No installation."""

import json
import re
import sys
import tomllib
from dataclasses import replace
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

from .canary import CanaryError, _require


def check_install(directory, *, protected, reviewed_sha, release):
    """Check an already staged pin in the candidate's Python environment.

    The catalog and the reviewer's pin are external authorities. Local metadata
    detects drift, not package authenticity. Check before starting Hermes.
    """
    _require(re.fullmatch(r"[0-9a-f]{40}", reviewed_sha)
             and release in ("2.0.0", "2.1.3"), "unreviewed plugin release")
    _require(protected, "provide existing profile plugin directories")
    try:
        root = Path(directory).resolve(strict=True)
        for other in protected:
            path = Path(other).resolve(strict=True)
            _require(not (root.is_relative_to(path)
                          or path.is_relative_to(root)),
                     "candidate shares a profile directory")
        files = [".hermes-catalog.json", "pyproject.toml", "plugin.yaml",
                 "__init__.py", "settings.py", "embedded.py"]
        if release == "2.1.3":
            files.append("sessions.py")
        for name in files:
            entry = root / name
            _require(entry.is_file() and not entry.is_symlink()
                     and entry.stat().st_nlink == 1, "missing or shared file")
        pin = json.loads((root / ".hermes-catalog.json").read_bytes())
        project = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))
        _require(pin["catalog_name"] == "hindsight"
                 and pin["sha"] == reviewed_sha
                 and pin["repo"] in (
                     "https://github.com/vectorize-io/hindsight",
                     "https://github.com/hindsightai/hindsight",
                 )
                 and project["project"]["version"] == release,
                 "staged plugin differs from review")
    except (KeyError, OSError, ValueError, TypeError):
        raise CanaryError("unreadable plugin metadata") from None
    floors = ((1, 3, 2), (1, 3, 2)) if release == "2.1.3" else (
        (0, 10, 1), (0, 10, 3),
    )
    for package, floor in zip(("hindsight-client", "hindsight-embed"),
                              floors, strict=True):
        try:
            candidate = version(package)
        except PackageNotFoundError:
            raise CanaryError("missing plugin dependency") from None
        _require(re.fullmatch(r"[01]\.\d+\.\d+", candidate)
                 and tuple(map(int, candidate.split("."))) >= floor,
                 "review required for plugin dependency")
    return root


def fixture_settings(probe, *, endpoint, legacy=False):
    """A complete non-secret test profile, independent of live defaults."""
    _require(type(legacy) is bool and (not legacy or probe.save),
             "unsupported capture mode")
    _require(re.fullmatch(r"http://127\.0\.0\.1:[1-9]\d{0,4}", endpoint)
             and int(endpoint.rsplit(":", 1)[1]) <= 65535,
             "use a separate loopback test endpoint")
    options = probe.payload["session"]
    return {
        "mode": "local_external", "api_url": endpoint, "bank_id": probe.bank,
        "bank_id_template": "", "mirror_to_own_bank": False,
        "memory_mode": "tools", "page_tools": False, "page_create_tool": False,
        "auto_recall": False, "auto_retain": probe.save,
        "recall_types": ["observation", "world", "experience"],
        "observation_scopes": "shared", "retain_user_prefix": "Mira",
        "retain_strategy": "",
        "retain_assistant_prefix": "Beacon (lab)",
        "retain_tags": options["tags"], "retain_context": options["context"],
        "retain_every_n_turns": 1, "mirror_builtin_memory": False,
        "sessions_api": not legacy, "thoughts": not legacy,
        "retain_tool_outputs": False,
    }


def check_provider(provider, probe, *, root, release, endpoint, legacy=False):
    """Check effective state after initialization in a fresh, isolated process.

    Return the exact document ID minted at startup for the session check.
    A legacy run writes the bare session ID instead.
    """
    module = sys.modules[type(provider).__module__]
    _require(Path(module.__file__).resolve() == root / "__init__.py"
             and getattr(module, "_USER_AGENT", None)
             == f"hindsight-hermes/{release}", "wrong loaded plugin")
    _require(release == "2.1.3" or (release == "2.0.0" and legacy),
             "unsupported capture mode")
    config = fixture_settings(probe, endpoint=endpoint, legacy=legacy)
    if release == "2.0.0":
        for key in ("sessions_api", "thoughts", "retain_tool_outputs",
                    "mirror_builtin_memory"):
            del config[key]
    expected = {"_" + key: wanted for key, wanted in config.items()}
    expected.update(
        _agent_context="primary", _parent_session_id="",
        _session_id=probe.session_id, _bank_source="bank_id",
        _write_bank_ids=[probe.bank], _additional_bank_ids=[],
        _recall_additional_bank_ids=[],
    )
    if release == "2.1.3":
        expected.update(_session_turn=0, _session_link=None)
    for key, wanted in expected.items():
        value = getattr(provider, key, ...)
        _require(type(value) is type(wanted) and value == wanted,
                 f"unexpected effective {key[1:]}")
    return replace(probe, document_id=provider._document_id)
