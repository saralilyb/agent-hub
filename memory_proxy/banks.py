"""Enrollment is an offline operator action. No proxy route can create banks."""

import re
from datetime import datetime

from .guards import BANK, checked, require

ROOT = "/v1/default/banks"
DEFAULTS = {
    "enable_observations": True,
    "enable_auto_consolidation": True,
    "session_document": False,
    "session_thoughts": False,
    "session_index_tool_output": False,
    "session_drop_saved_turns": False,
    "session_retention_days": 7,
}


def _stamp(value):
    # The system Python on Athena predates ISO 8601 'Z' support.
    return datetime.fromisoformat(
        value.removesuffix("Z") + "+00:00" if value.endswith("Z") else value
    )


def _call(upstream, method, suffix, payload=None):
    status, result = upstream(method, ROOT + suffix, payload)
    require(200 <= status < 300 and isinstance(result, dict), 502)
    return result


def inventory(upstream):
    page = _call(upstream, "GET", "?limit=1000")
    banks = {b["bank_id"]: b["created_at"] for b in page["banks"]}
    require(
        page["offset"] == 0
        and len(banks) == len(page["banks"]) == page["total"],
        409,
    )
    return banks


def _aliases(upstream, bank):
    require(
        re.fullmatch(r"[a-zA-Z0-9_.:-]{1,160}", bank)
        and bank not in (".", ".."),
        409,
    )
    result = _call(upstream, "GET", f"/{bank}/aliases")
    require(result["bank_id"] == bank, 409)
    return {a["alias"] for a in result["aliases"]}


def verify(upstream, bank, *, created_at=None):
    """Match an actual bank and its creation time, never a display alias."""
    checked(bank, BANK)
    actual = inventory(upstream).get(bank)
    require(
        actual
        and _stamp(actual).tzinfo
        and (created_at is None or actual == created_at),
        409,
    )
    require(not _aliases(upstream, bank), 409)
    data = _call(upstream, "GET", f"/{bank}/config")
    require(data["bank_id"] == bank, 409)
    require(
        all(
            type(data["config"][k]) is type(value)
            and data["config"][k] == value
            for k, value in DEFAULTS.items()
        ),
        409,
    )
    return {bank: actual}


def create(upstream, bank, *, before_put=None):
    """Only under exclusive maintenance. PUT is an upsert in 1.4."""
    checked(bank, BANK)
    require(bank != "shared")
    banks = inventory(upstream)
    require(bank not in banks, 409)
    for other in banks:
        require(bank not in _aliases(upstream, other), 409)
    purpose = (
        "reusable, non-personal engineering practices"
        if bank == "workbench"
        else "this project's decisions, constraints and verified fixes"
    )
    if before_put:
        before_put(bank)
    data = _call(
        upstream,
        "PUT",
        "/" + bank,
        {
            "name": bank,
            "enable_observations": True,
            "retain_mission": "Keep explicit evidence for "
            + purpose
            + ". Preserve attribution, scope, revisions and corrections. "
            "Do not infer personal preferences.",
            "observations_mission": "Consolidate "
            + purpose
            + ". Preserve sources and reconcile superseded decisions.",
        },
    )
    require(data["bank_id"] == bank, 409)
    _call(upstream, "PATCH", f"/{bank}/config", {"updates": DEFAULTS})
    return verify(upstream, bank)


class Pinned:
    """Recheck pins and authority before handing data to the transport."""

    def __init__(self, upstream, approvals, check):
        self.upstream = upstream
        self.approvals = approvals
        self.check = check

    def _probe(self, method, path, payload=None):
        if self.check:
            self.check()
        return self.upstream(method, path, payload)

    def __call__(self, method, path, payload=None, *, before_send=None):
        require(path.startswith(ROOT + "/"))
        bank, _, _ = path.removeprefix(ROOT + "/").partition("/")
        require(bank in self.approvals)
        # Administrative changes still require exclusive maintenance.
        verify(self._probe, bank, created_at=self.approvals[bank])
        if self.check:
            self.check()
        if before_send is not None:
            before_send()
        return self.upstream(method, path, payload)


def scoped(upstream, approvals, *, check=None):
    """No implicit fallback if a pinned bank was removed or recreated."""
    require(isinstance(approvals, dict) and approvals)
    for bank, stamp in approvals.items():
        checked(bank, BANK)
        require(isinstance(stamp, str) and _stamp(stamp).tzinfo)
    return Pinned(upstream, approvals, check)


def restored(upstream, approvals, ledger):
    """Only reopen after an independent check for unaccounted launch IDs."""
    require(ledger.sent_banks() <= approvals.keys(), 409)
    for bank, stamp in approvals.items():
        verify(upstream, bank, created_at=stamp)
        page = _call(upstream, "GET", f"/{bank}/sessions?q=am-&limit=1")
        # A restored row absent from the ledger is quarantined, never
        # automatically deleted by a prefix match.
        require(page["total"] == 0 and not page["items"], 409)
