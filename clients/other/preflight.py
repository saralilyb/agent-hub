"""Offline Hub routing checks for T3 providers and standalone Antigravity."""

import json
import sys

from clients.memory.engines import READ_TOOLS
from memory_proxy.guards import BANK, LABEL, Refused, checked, fields, require

IDENTITY = ("launcher", "engine", "host", "principal", "bank")
ROUTES = {
    ("cli", "antigravity"),
    ("t3", "antigravity"),
    ("t3", "codex"),
    ("t3", "claude"),
}


def _identity(row):
    for key in IDENTITY:
        checked(row[key], BANK if key == "bank" else LABEL)


def preflight(snapshot):
    """Compare a trusted target with nonsecret observations. Never authorize."""
    fields(snapshot, "expected", "registrations", "whoami")
    target = snapshot["expected"]
    fields(target, *IDENTITY)
    _identity(target)
    route = target["launcher"], target["engine"]
    require(route in ROUTES)
    hubs = snapshot["registrations"]
    require(isinstance(hubs, list) and len(hubs) <= 32)
    issues = set()
    for hub in hubs:
        fields(hub, "source", "name", "transport", "principal")
        require(hub["source"] in ("profile", "t3"))
        checked(hub["name"], LABEL)
        checked(hub["principal"], LABEL)
        require(hub["transport"] in ("stdio", "http"))
        if hub["transport"] != "stdio":
            issues.add("non_stdio_hub")
        if hub["principal"] != target["principal"]:
            issues.add("wrong_bridge_principal")
        if hub["source"] != ("t3" if route[0] == "t3" else "profile"):
            issues.add("wrong_launcher_source")

    if not hubs:
        issues.add("missing_hub")
    elif len(hubs) > 1:
        issues.add("multiple_registrations")
        if len({h["name"] for h in hubs}) > 1:
            issues.add("duplicate_hub_aliases")
        for name in {h["name"] for h in hubs}:
            same = [h for h in hubs if h["name"] == name]
            if {h["source"] for h in same} == {"profile", "t3"}:
                if route == ("t3", "antigravity"):
                    issues.add("profile_shadows_t3")
                if route == ("t3", "codex") and len(
                    {h["transport"] for h in same}
                ) > 1:
                    issues.add("mixed_codex_transports")

    observed = snapshot["whoami"]
    if observed is None:
        issues.add("missing_whoami")
    else:
        fields(observed, *IDENTITY, "live", "grants")
        _identity(observed)
        for key in IDENTITY:
            if observed[key] != target[key]:
                issues.add("wrong_" + key)
        grants = observed["grants"]
        require(isinstance(grants, list))
        for grant in grants:
            checked(grant, LABEL)
        if sorted(grants) != sorted(READ_TOOLS):
            issues.add("unexpected_read_only_grants")
        if observed["live"] is not False:
            issues.add("live_must_be_off")
    return {
        "routing_issues": sorted(issues),
        "foreground_eligible": False,
        "blocker": "unverified_foreground_adapter",
    }


def _unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def main():
    try:
        require(len(sys.argv) == 1)
        raw = sys.stdin.buffer.read(16385)
        require(len(raw) <= 16384)
        report = preflight(json.loads(raw, object_pairs_hook=_unique))
    except (OSError, Refused, ValueError, RecursionError):
        print('{"error":"invalid_projection","foreground_eligible":false}')
        return 2
    print(json.dumps(report))
    return int(bool(report["routing_issues"]))


if __name__ == "__main__":
    sys.exit(main())
