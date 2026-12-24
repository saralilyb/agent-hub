"""Translate a small agent vocabulary into bank-local Hindsight 1.4 calls."""

import re
import uuid
from urllib.parse import urlencode

from .guards import (
    CHUNK,
    DOCUMENT,
    LABEL,
    Refused,
    brief,
    checked,
    digest,
    excerpt,
    fields,
    require,
    sha,
)


def check_query(args):
    fields(args, "query", "max_tokens")
    tokens = args["max_tokens"]
    require(type(tokens) is int and 256 <= tokens <= 4096, 400)
    return brief(args["query"])


def query(call, action, args):
    topic = check_query(args)
    tokens = args["max_tokens"]
    common = {"query": topic, "max_tokens": tokens, "budget": "low"}
    if action == "reflect":
        result = call(
            "POST",
            "reflect",
            dict(
                common,
                include={"facts": {}},
                exclude_mental_models=True,
            ),
        )
        return {
            "synthesis": excerpt(result["text"], 12000),
            "facts": facts((result.get("based_on") or {}).get("memories", [])),
        }
    result = call(
        "POST",
        "memories/recall",
        dict(
            common,
            types=["observation", "world", "experience"],
            include={
                "source_facts": {"max_tokens": tokens},
                "chunks": {"max_tokens": tokens},
                "entities": None,
            },
        ),
    )
    sources = result.get("source_facts") or {}
    chunks = result.get("chunks") or {}
    records = result["results"] + list(sources.values())
    originals = []
    seen = set()
    for row in records:
        chunk = row.get("chunk_id")
        source = row.get("document_id")
        if not chunk or chunk in seen or not source or chunk not in chunks:
            continue
        part = chunks[chunk]
        if part.get("id") != chunk or part.get("truncated", True):
            continue
        # Saved Sessions can be JSONL transcripts. They are never a single
        # original passage, even if recall returns them as one chunk.
        if re.search(
            r'"role"\s*:\s*"(system|assistant|user|tool)"', part["text"]
        ):
            continue
        checked(source, DOCUMENT)
        checked(chunk, CHUNK)
        note = source.startswith(("hub-note-", "project-note-"))
        attribution = (
            attributed(row.get("metadata"), part["text"]) if note else {}
        )
        if note and not attribution:
            # A later record for this same chunk may carry its metadata.
            continue
        original = {
            "document_id": source,
            "chunk_id": chunk,
            "text": note_excerpt(part["text"], attribution, 12000),
            "passage_sha256": sha(part["text"]),
        }
        original.update(attribution)
        originals.append(original)
        seen.add(chunk)
    truncated = bool(result.get("source_facts_truncated"))
    return {
        "facts": facts(records),
        "originals": originals,
        "source_facts_truncated": truncated,
    }


def facts(records):
    output = []
    for row in records:
        # An extracted fact is normally a paraphrase. Permit the generated
        # correction suffix only for the exact, attributed note body.
        text = row["text"]
        source = row.get("document_id")
        meta = {}
        if isinstance(source, str) and source.startswith(
            ("hub-note-", "project-note-")
        ):
            meta = attributed(row.get("metadata"), text)
        fact = {"text": note_excerpt(text, meta)}
        for key in ("id", "document_id", "chunk_id", "type"):
            if row.get(key):
                pattern = CHUNK if key == "chunk_id" else DOCUMENT
                fact[key] = checked(row[key], pattern)
        if sources := row.get("source_fact_ids"):
            fact["source_fact_ids"] = [checked(i, DOCUMENT) for i in sources]
        if row.get("mentioned_at"):
            fact["mentioned_at"] = excerpt(row["mentioned_at"], 64)
        output.append(fact)
    return output


def document(call, doc_id):
    checked(doc_id, DOCUMENT)
    data = call("GET", f"documents/{doc_id}")
    require(data["id"] == doc_id, 502)
    return data


def attributed(metadata, text):
    if (
        not metadata
        or metadata.get("via") not in ("agent-hub", "native-project")
        or metadata.get("content_sha256") != sha(text)
    ):
        return {}
    result = {
        "source": checked(metadata["source"], LABEL),
        "kind": checked(metadata["kind"], LABEL),
    }
    if metadata.get("supersedes"):
        result["supersedes"] = checked(metadata["supersedes"], DOCUMENT)
    return result


def note_excerpt(text, attribution, limit=4000):
    """An attributed correction ends with a generated 49-character ID.

    Screen everything else and retain the exact body its hash attests to.
    Neither free-form text nor note input gets a long-token exception.
    """
    prior = attribution.get("supersedes")
    if (
        attribution.get("kind") == "correction"
        and prior
        and re.fullmatch(
            r"project-note-[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}"
            r"-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            prior,
        )
        and text.endswith("\nSupersedes: " + prior)
    ):
        excerpt(text[: -len(prior)], limit - len(prior))
        return text
    return excerpt(text, limit)


def revisions(call, ledger, bank, data):
    """Show a verified correction even when only the old rule ranked."""
    originals = data.get("originals", [])
    have = {r["document_id"] for r in originals}
    todo = originals.copy() + list(data["facts"])
    links = {}
    reads = 0
    for row in todo:
        doc = row.get("document_id")
        if not doc:
            continue
        if doc not in links:
            links[doc] = ledger.corrections(bank, sha(doc))
        links_for_doc = links[doc]
        if not links_for_doc:
            continue
        pending = sorted(k for k, v in links_for_doc.items() if not v)
        if pending:
            row["unconfirmed_corrections"] = pending
            data["check_corrections"] = True
        links_for_doc = {k: v for k, v in links_for_doc.items() if v}
        if not links_for_doc:
            continue
        row["superseded_by"] = sorted(links_for_doc)
        if len(links_for_doc) > 1:
            data["conflicting_corrections"] = True
        for newer, expected in links_for_doc.items():
            if newer in have:
                continue
            have.add(newer)
            if reads >= 4 or "originals" not in data:
                data["check_corrections"] = True
                continue
            reads += 1
            try:
                record = document(call, newer)
            except Refused as exc:
                if exc.status != 404:
                    raise
                data["check_corrections"] = True
                continue
            text = record["original_text"]
            meta = attributed(record.get("document_metadata"), text)
            require(
                meta.get("supersedes") == doc and sha(text) == expected, 409
            )
            item = {
                "document_id": newer,
                "text": note_excerpt(text, meta),
                "document_sha256": expected,
                "updated_at": excerpt(record["updated_at"], 64),
                **meta,
            }
            originals.append(item)
            todo.append(item)


def citation(call, source):
    """A model-authored summary and a verified excerpt remain distinct."""
    if not source:
        return None
    doc_id = source["document_id"]
    quote = source.get("quote")
    if not (isinstance(quote, str) and 0 < len(quote) <= 2000):
        return None
    try:
        original = document(call, doc_id)
    except Refused as exc:
        if exc.status == 404:
            return None
        raise
    body = original.get("original_text")
    if not body or quote not in body:
        return None
    meta = original.get("document_metadata") or {}
    attribution = {}
    if doc_id.startswith(("hub-note-", "project-note-")):
        attribution = attributed(meta, body)
        if not attribution or len(body) > 2500:
            return None
        # Short notes contain the decision, rationale and evidence. The
        # upstream preview can quote just the rationale or obsolete value.
        quote = body
    return {
        **attribution,
        "document_id": doc_id,
        "text": note_excerpt(quote, attribution),
        "updated_at": excerpt(original["updated_at"], 64),
        "document_sha256": sha(body),
    }


def operation(bank, principal, request_id):
    identity = [bank, principal, checked(request_id, LABEL)]
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "agent-hub/" + digest(identity)))


def make_note(binding, args):
    fields(
        args,
        "request_id",
        "content",
        "rationale",
        "evidence",
        "kind",
        "supersedes",
    )
    key = checked(args["request_id"], LABEL)
    kind = args["kind"]
    require(kind in ("decision", "fix", "constraint", "correction"), 400)
    prior = args["supersedes"]
    if kind == "correction":
        checked(prior, DOCUMENT)
    else:
        require(prior is None, 400)
    op = operation(binding.bank, binding.principal, key)
    native = binding.launcher == "native"
    via = "native-project" if native else "agent-hub"
    doc_id = ("project-note-" if native else "hub-note-") + op
    require(prior != doc_id, 409)
    lines = [
        f"Agent {kind}: {brief(args['content'], 1200)}",
        "Rationale: " + brief(args["rationale"], 500),
        "Evidence: " + brief(args["evidence"], 200),
    ]
    if prior:
        lines.append("Supersedes: " + prior)
    text = "\n".join(lines)
    meta = {
        "via": via,
        "source": binding.principal,
        "engine": binding.engine,
        "host": binding.host,
        "launcher": binding.launcher,
        "bank": binding.bank,
        "kind": kind,
        "content_sha256": sha(text),
    }
    if prior:
        meta["supersedes"] = prior
    item = {
        "document_id": doc_id,
        "content": text,
        "metadata": meta,
        "context": f"Note by {binding.principal}. Not human testimony.",
        "tags": [
            f"agent:{binding.engine}",
            f"host:{binding.host}",
            "via:" + via,
            f"kind:{kind}",
        ],
        "observation_scopes": "shared",
    }
    return {"operation_id": op, "items": [item], "async": True}


def lookup(call, op):
    try:
        result = call("GET", f"operations/{op}")
    except Refused as exc:
        if exc.status == 404:
            return "not_found"
        raise
    require(result.get("operation_id") == op, 502)
    require(
        result["status"]
        in (
            "pending",
            "processing",
            "completed",
            "failed",
            "cancelled",
            "not_found",
        ),
        502,
    )
    return result["status"]


class _Claimed(Exception):
    """Another request won the race after our read-only preflight."""


def retain(call, ledger, binding, args, now, limit, *, submit=None):
    require(binding.write)
    body = make_note(binding, args)
    item = body["items"][0]
    op, doc_id = body["operation_id"], item["document_id"]
    if prior := args["supersedes"]:
        document(call, prior)
    claim = op, binding.principal, digest(body), now, limit
    state = ledger.reserve(*claim, check_only=True)
    status = "not_found" if state == "available" else lookup(call, op)
    accepted = state == "accepted" or status != "not_found"
    if status == "not_found":
        # Operations expire. Never overwrite a matching or conflicting
        # document after losing a response, or after restoring the ledger.
        try:
            existing = document(call, doc_id)
        except Refused as exc:
            if exc.status != 404:
                raise
            existing = None
        if existing is not None:
            # A restored ledger must not pin a mismatched caller's body.
            verify_item(existing, item)
            if state == "available":
                ledger.reserve(*claim)
            status = "completed"
            accepted = True
    if not accepted and state == "available":
        pending = (binding.bank, sha(prior), doc_id) if prior else None

        def claim_once():
            nonlocal state
            # The real transport calls this after the final pin and
            # authority checks. Never clear a possibly submitted operation.
            state = ledger.reserve(*claim, pending=pending)
            if state != "new":
                raise _Claimed

        try:
            if submit is None:
                claim_once()
                result = call("POST", "memories", body)
            else:
                result = submit(body, claim_once)
        except _Claimed:
            accepted = state == "accepted"
        else:
            require(
                state == "new"
                and result.get("success") is True
                and result.get("async") is True
                and result.get("operation_id") == op
                and result.get("bank_id") == binding.bank
                and result.get("items_count") == 1,
                502,
            )
            ledger.accepted(op)
            accepted = True
            status = lookup(call, op)
    if status != "not_found":
        ledger.accepted(op)
    receipt = {
        "document_id": doc_id,
        "operation_id": op,
        "status": status,
        "content_sha256": item["metadata"]["content_sha256"],
        "accepted": accepted,
        "stored": False,
    }
    if status != "completed":
        return receipt

    doc = document(call, doc_id)
    verify_item(doc, item)
    params = urlencode({"document_id": doc_id, "limit": 100})
    rows = call("GET", f"memories/list?{params}")["items"]
    ids = [
        checked(row["id"], DOCUMENT)
        for row in rows
        if row.get("document_id") == doc_id
        and row.get("fact_type") in ("world", "experience")
        and row.get("state", "valid") == "valid"
    ]
    if ids and args["supersedes"]:
        ledger.revision(
            binding.bank,
            sha(args["supersedes"]),
            doc_id,
            receipt["content_sha256"],
        )
    return dict(receipt, source_ids=ids, stored=bool(ids))


def verify_item(doc, item):
    require(
        doc["original_text"] == item["content"]
        and item["metadata"].items()
        <= (doc.get("document_metadata") or {}).items(),
        409,
    )
