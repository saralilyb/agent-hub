"""Local OTLP JSON snapshots of the existing UTC-day diagnostics."""

import time
from datetime import date

from . import diagnostics
from .protocol import TOOLS

_EPOCH = date(1970, 1, 1)
_DAY_NS = 86_400_000_000_000


def _attr(key, value):
    return {"key": key, "value": {"stringValue": value}}


def snapshot(home):
    """Read only existing counts. Rebuild every field from a closed schema."""
    rows = diagnostics.summary(home)
    if not rows:
        return {"resourceMetrics": []}
    today = time.time_ns() // _DAY_NS
    points = []
    for row in rows:
        day = (date.fromisoformat(row["date"]) - _EPOCH).days
        client, action, event = row["client"], row["action"], row["event"]
        count = row["count"]
        if not (
            today - diagnostics.DAYS < day <= today
            and client in diagnostics.CLIENTS
            and (action == "prompt" or action in TOOLS.values())
            and event in diagnostics.EVENTS
            and type(count) is int
            and 0 < count < 2**63
        ):
            raise ValueError("Invalid diagnostic counter")
        points.append(
            {
                "attributes": [
                    _attr("client", client),
                    _attr("action", action),
                    _attr("event", event),
                ],
                "timeUnixNano": str(day * _DAY_NS),
                "asInt": str(count),
            }
        )
    metric = {
        "name": "project_memory.daily_events",
        "description": "Events by UTC day. Today's count is partial.",
        "unit": "{event}",
        "gauge": {"dataPoints": points},
    }
    resource = {"attributes": [_attr("service.name", "project-memory")]}
    scope = {"name": "project_memory.native"}
    group = {"scope": scope, "metrics": [metric]}
    return {
        "resourceMetrics": [{"resource": resource, "scopeMetrics": [group]}]
    }
