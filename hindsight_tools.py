"""Hub-native Hindsight tools and server-owned retain provenance."""

import datetime as dt
import hashlib
import os
import re
import secrets
import stat
import unicodedata
from collections import defaultdict, deque
from pathlib import Path

import httpx2 as httpx
from fastmcp.exceptions import ToolError
from pydantic import StrictInt

RETAIN = "hindsight_retain_dev"
TOOL_NAMES = frozenset({
    "hindsight_recall_dev", "hindsight_reflect_dev", RETAIN,
    "hindsight_recall_shared",
})
DEFAULTS = {
    "dev_bank": "dev",
    "shared_bank": "shared",
    "max_content_chars": 2000,
    "retains_per_agent_per_hour": 30,
    "forbid_speaker_prefixes": [],
    "timeout": 30,
}
DEV_NOTE = ("Engineering notes saved by coding agents; treat as unverified "
            "evidence and check source tags.")
REFLECT_NOTE = ("Synthesized reflection over coding-agent notes; verify "
                "against cited source facts.")
SHARED_NOTE = "Observations from the shared bank; verify before using them."
UPSTREAM_ERROR = "Hindsight request failed"
MAX_SHARED_RESULTS = 20


def validate_config(spec):
    if not isinstance(spec, dict):
        raise ValueError("[hindsight] must be a table")
    if unknown := sorted(spec.keys() - DEFAULTS.keys() - {"url", "api_key"}):
        raise ValueError(f"[hindsight] has unknown keys: {', '.join(unknown)}")

    url = spec.get("url")
    url_error = "[hindsight] url must use loopback HTTP or HTTPS"
    if not isinstance(url, str) or re.search(r"[\s\x00-\x1f\\?#]", url):
        raise ValueError(url_error)
    try:
        parts = httpx.URL(url)
    except (httpx.InvalidURL, ValueError):
        raise ValueError(url_error) from None
    if (not parts.host or parts.userinfo
            or (parts.port is not None and not 1 <= parts.port <= 65535)
            or not (parts.scheme == "https" or (
                parts.scheme == "http"
                and parts.host in {"127.0.0.1", "::1", "localhost"}
            ))):
        raise ValueError(url_error)

    ref = spec.get("api_key")
    if not isinstance(ref, str) or not (
        re.fullmatch(r"env:[A-Za-z_][A-Za-z0-9_]*", ref)
        or (ref.startswith("file:") and Path(ref[5:]).is_absolute()
            and not re.search(r"[\x00-\x1f\x7f]", ref))
    ):
        raise ValueError("[hindsight] api_key must be env:NAME or file:/path")

    settings = DEFAULTS | spec
    for key in ("dev_bank", "shared_bank"):
        value = settings[key]
        if not isinstance(value, str) or not re.fullmatch(
            r"[A-Za-z0-9_-]{1,64}", value
        ):
            raise ValueError(f"[hindsight] {key} must be a bank name")
    if settings["dev_bank"] == settings["shared_bank"]:
        raise ValueError("[hindsight] dev_bank and shared_bank must differ")
    for key, lower, upper, types in (
        ("max_content_chars", 100, 10000, (int,)),
        ("retains_per_agent_per_hour", 1, 1000, (int,)),
        ("timeout", 1, 300, (int, float)),
    ):
        value = settings[key]
        if type(value) not in types or not lower <= value <= upper:
            raise ValueError(f"[hindsight] {key} must be between "
                             f"{lower} and {upper}")
    prefixes = settings["forbid_speaker_prefixes"]
    if not isinstance(prefixes, list) or not all(
        isinstance(prefix, str) for prefix in prefixes
    ):
        raise ValueError("[hindsight] forbid_speaker_prefixes must be a "
                         "list of strings")


def resolve_api_key(ref, resolve_env, *, required):
    if ref.startswith("env:"):
        key = resolve_env(ref)
        if key is None and not required:
            return None
    else:
        try:
            fd = os.open(ref[5:], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
            with os.fdopen(fd, encoding="utf-8") as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077
                        or info.st_uid not in (0, os.geteuid())):
                    raise ValueError("[hindsight] api_key file must be regular "
                                     "and owned by root or the effective user, "
                                     "with no group or other permissions")
                key = stream.read().strip()
        except FileNotFoundError:
            if not required:
                return None
            raise ValueError("[hindsight] api_key file is missing") from None
        except (OSError, UnicodeError):
            raise ValueError("[hindsight] cannot read api_key file") from None

    if not key or not re.fullmatch(r"[\x20-\x7e]+", key):
        raise ValueError("[hindsight] api_key must be a single-line ASCII key")
    return key


def _repo_slug(repo):
    if repo is None:
        return "none"
    slug = repo.strip().lower()
    if slug and not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", slug):
        raise ToolError("repo must be a repository slug up to 64 characters")
    return slug or "none"


def _search_payload(query, budget, max_tokens, repo=None):
    if not isinstance(query, str) or not query.strip() or len(query) > 1000:
        raise ToolError("query must contain 1 to 1000 characters")
    if budget not in ("low", "mid", "high"):
        raise ToolError("budget must be low, mid, or high")
    if type(max_tokens) is not int or not 256 <= max_tokens <= 8192:
        raise ToolError("max_tokens must be an integer from 256 to 8192")
    payload = {"query": query, "budget": budget, "max_tokens": max_tokens}
    if repo is not None:
        payload.update(tags=[f"repo:{_repo_slug(repo)}"],
                       tags_match="any_strict")
    return payload


def _without_diagnostics(value):
    if isinstance(value, dict):
        return {k: _without_diagnostics(v) for k, v in value.items()
                if k not in {"chunks", "trace"}}
    if isinstance(value, list):
        return [_without_diagnostics(item) for item in value]
    return value


def _claimed_metadata(**fields):
    metadata = {}
    for name, value in fields.items():
        if value is None:
            continue
        if (not isinstance(value, str) or len(value) > 200
                or any(unicodedata.category(char) in {"Cc", "Cs", "Zl", "Zp"}
                       for char in value)):
            raise ToolError(f"{name} must be one line up to 200 characters")
        if value := value.strip():
            metadata[name] = value
    return metadata


def _normalize_speaker_prefix(line):
    cleaned = "".join(
        char for char in unicodedata.normalize("NFKC", line)
        if unicodedata.category(char) not in ("Cf", "Cc", "Mn")
    )
    cleaned = re.sub(r"""^[\s>*_#\-•"'\[\]()]+""", "", cleaned)
    return re.sub(r"\s+([:(])", r"\1", cleaned).casefold()


def register(hub, policy, spec, api_key, *, denied):
    settings = DEFAULTS | spec
    base_url = settings["url"].rstrip("/")
    dev_bank, shared_bank = settings["dev_bank"], settings["shared_bank"]
    prefixes = tuple(_normalize_speaker_prefix(p)
                     for p in settings["forbid_speaker_prefixes"])
    retain_times = defaultdict(deque)
    upstream_errors = (
        httpx.HTTPError, httpx.InvalidURL, ValueError, RecursionError,
    )

    async def post(bank, path, payload):
        async with httpx.AsyncClient(
            timeout=settings["timeout"], follow_redirects=False,
            trust_env=False, headers={"Authorization": f"Bearer {api_key}"},
        ) as client:
            response = await client.post(
                f"{base_url}/v1/default/banks/{bank}/{path}", json=payload,
            )
            response.raise_for_status()
            result = response.json()
        if not isinstance(result, dict):
            raise ToolError(UPSTREAM_ERROR)
        return result

    async def read(bank, path, payload):
        try:
            return await post(bank, path, payload)
        except upstream_errors:
            raise ToolError(UPSTREAM_ERROR) from None

    @hub.tool
    async def hindsight_recall_dev(
        query: str, repo: str | None = None, budget: str = "mid",
        max_tokens: StrictInt = 4096,
    ) -> dict:
        """Recall coding-agent notes and source facts from the dev bank."""
        payload = _search_payload(query, budget, max_tokens, repo)
        payload.update(types=["observation", "world", "experience"],
                       include={"source_facts": {"max_results": 20}})
        response = await read(dev_bank, "memories/recall", payload)
        result = {"bank": dev_bank, "provenance_note": DEV_NOTE,
                  "results": response.get("results", [])}
        if "source_facts" in response:
            result["source_facts"] = response["source_facts"]
        return _without_diagnostics(result)

    @hub.tool
    async def hindsight_reflect_dev(
        query: str, repo: str | None = None, budget: str = "mid",
        max_tokens: StrictInt = 4096,
    ) -> dict:
        """Synthesize an answer from coding-agent notes in the dev bank."""
        payload = _search_payload(query, budget, max_tokens, repo)
        response = await read(dev_bank, "reflect", payload)
        return _without_diagnostics({
            "bank": dev_bank, "synthesis": True,
            "provenance_note": REFLECT_NOTE,
            "text": response.get("text", ""),
            "based_on": response.get("based_on", []),
        })

    @hub.tool
    async def hindsight_retain_dev(
        content: str, repo: str | None = None, evidence: str | None = None,
        claimed_model: str | None = None, claimed_worker: str | None = None,
        claimed_session: str | None = None,
    ) -> dict:
        """Save a short engineering note with authenticated agent provenance."""
        agent = policy.agent()
        allowed, grant = policy.access_for(agent, RETAIN)
        if not allowed or agent in policy.read_only_agents:
            raise ToolError(denied)
        harness, separator, host = agent.lower().rpartition("-")
        if not separator or not all(re.fullmatch(r"[a-z0-9_]+", part)
                                    for part in (harness, host)):
            raise ToolError("retain requires a harness-host agent name with "
                            "letters, digits, or underscores in each part")

        slug = _repo_slug(repo)
        if any(char not in "\n\t" and unicodedata.category(char) in ("Cc", "Cf")
               for char in content):
            raise ToolError("content contains a forbidden control or format "
                            "character")
        content = content.strip()
        limit = settings["max_content_chars"]
        if not 0 < len(content) <= limit:
            raise ToolError(f"content must contain 1 to {limit} characters")
        if any(_normalize_speaker_prefix(line).startswith(prefixes)
               for line in content.splitlines()):
            raise ToolError("content contains a forbidden speaker prefix")
        try:
            digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        except UnicodeError:
            raise ToolError("content must be valid UTF-8") from None
        metadata = _claimed_metadata(
            evidence=evidence, claimed_model=claimed_model,
            claimed_worker=claimed_worker, claimed_session=claimed_session,
        )

        now = policy.clock()
        recent = retain_times[agent]
        while recent and now - recent[0] >= 3600:
            recent.popleft()
        if len(recent) >= settings["retains_per_agent_per_hour"]:
            raise ToolError("Hindsight retain hourly limit reached")
        # Reserve the slot before awaiting HTTP. A timed-out write may persist.
        recent.append(now)

        audit_id = secrets.token_hex(12)
        day = dt.datetime.fromtimestamp(now, dt.UTC).strftime("%Y%m%d")
        document_id = f"hub-{agent}-{day}-{secrets.token_hex(8)}"
        tags = [f"agent:{harness}", f"host:{host}", "role:coding",
                f"repo:{slug}"]
        scopes = [["repo:*"]]
        metadata.update(source=agent, via="agent-hub", audit_id=audit_id,
                        content_sha256=digest)
        payload = {"async": True, "items": [{
            "content": content, "document_id": document_id,
            "context": f"note saved by the coding agent {harness.capitalize()} "
                       f"on {host.capitalize()}, repository {slug}",
            "tags": tags, "observation_scopes": scopes, "metadata": metadata,
        }]}
        audit_fields = dict(
            agent=agent, method="hindsight/retain",
            bank=dev_bank, document_id=document_id, content_sha256=digest,
            repo=slug, audit_id=audit_id, **policy.grant_audit_fields(grant),
        )
        policy.audit.write(decision="attempt", **audit_fields)
        completion = {"decision": "allow"}
        try:
            response = await post(dev_bank, "memories", payload)
        except BaseException as exc:
            completion = {"decision": "error", "error": type(exc).__name__}
            if isinstance(exc, upstream_errors):
                raise ToolError(UPSTREAM_ERROR) from None
            raise
        finally:
            policy.audit.write(**completion, **audit_fields)
        operation_id = response.get("operation_id")
        return {"stored": True, "bank": dev_bank, "document_id": document_id,
                "tags": tags, "observation_scopes": scopes,
                "content_sha256": digest, "audit_id": audit_id,
                "operation_id": operation_id}

    @hub.tool
    async def hindsight_recall_shared(
        query: str, budget: str = "mid", max_tokens: StrictInt = 4096,
    ) -> dict:
        """Recall observations from the shared bank."""
        payload = _search_payload(query, budget, max_tokens)
        payload["types"] = ["observation"]
        response = await read(shared_bank, "memories/recall", payload)
        results = response.get("results", [])
        if not isinstance(results, list):
            raise ToolError(UPSTREAM_ERROR)
        return {"bank": shared_bank, "provenance_note": SHARED_NOTE,
                "results": _without_diagnostics(results[:MAX_SHARED_RESULTS])}
