import json
import subprocess
import sys

import pytest

from clients.other.preflight import preflight


def row(engine="antigravity", launcher="t3"):
    owner = launcher if launcher == "t3" else engine
    principal = owner + "-athena"
    target = dict(launcher=launcher, engine=engine, host="athena",
                  principal=principal, bank="workbench")
    hub = dict(source="t3" if launcher == "t3" else "profile",
               name="agent_hub", transport="stdio", principal=principal)
    observed = dict(**target, live=False, grants=[
        "hub_whoami", "hindsight_recall", "hindsight_reflect",
    ])
    return dict(expected=target, registrations=[hub], whoami=observed)


@pytest.mark.parametrize(("engine", "launcher"), [
    ("codex", "t3"), ("claude", "t3"), ("antigravity", "t3"),
    ("antigravity", "cli"),
])
def test_matching_projection_cannot_admit_client(engine, launcher):
    report = preflight(row(engine, launcher))
    assert report["routing_issues"] == []
    assert report["foreground_eligible"] is False


@pytest.mark.parametrize(("engine", "name", "transport", "cause"), [
    ("antigravity", "agent_hub", "stdio", "profile_shadows_t3"),
    ("claude", "hub", "stdio", "duplicate_hub_aliases"),
    ("codex", "agent_hub", "http", "mixed_codex_transports"),
])
def test_nested_launcher(engine, name, transport, cause):
    sample = row(engine)
    sample["registrations"].append(dict(
        source="profile", name=name, transport=transport,
        principal=engine + "-athena",
    ))
    issues = preflight(sample)["routing_issues"]
    assert {cause, "multiple_registrations", "wrong_launcher_source",
            "wrong_bridge_principal"} <= set(issues)


def test_unauthorized_or_missing_identity():
    sample = row()
    sample["whoami"].update(launcher="cli", engine="claude", host="yuu",
                            bank="shared", live=True, principal="claude-yuu")
    sample["whoami"]["grants"].append("hindsight_retain")
    assert set(preflight(sample)["routing_issues"]) == {
        "wrong_principal", "wrong_bank", "wrong_host", "wrong_launcher",
        "wrong_engine", "unexpected_read_only_grants", "live_must_be_off",
    }
    sample.update(registrations=[], whoami=None)
    assert preflight(sample)["routing_issues"] == [
        "missing_hub", "missing_whoami",
    ]


@pytest.mark.parametrize(("data", "status"), [
    (json.dumps(row()), 0),
    (json.dumps(dict(row(), whoami=None)), 1),
    (json.dumps(dict(row(), mcpServers="PRIVATE")), 2),
    (json.dumps(row()).replace('"live":', '"live":"PRIVATE", "live":'), 2),
    (json.dumps(row("other")), 2),
    ("PRIVATE" * 3000, 2),
])
def test_cli_returns_codes_only(data, status):
    result = subprocess.run(
        [sys.executable, "-m", "clients.other.preflight"], input=data,
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == status
    assert not result.stderr and "PRIVATE" not in result.stdout
    assert json.loads(result.stdout)["foreground_eligible"] is False
