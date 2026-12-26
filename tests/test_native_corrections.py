"""Real native note IDs must survive all three source-display paths."""

from contextlib import closing

import pytest
from context_stack import BANK, NOTE
from test_native_broker import Conversation

from memory_proxy import notes
from memory_proxy.guards import Refused, brief, sha


@pytest.mark.parametrize("rank_latest", [True, False])
def test_native_correction_survives_recall_and_advice(tmp_path, rank_latest):
    c = Conversation(tmp_path.resolve(), "codex")
    with closing(c.ledger):
        c.start()

        def save(ticket, args):
            c.ticket(ticket, "retain", args)
            result = c.call(ticket, "retain", args)
            assert result["stored"]
            return result["document_id"]

        first = save("initial", NOTE)
        correction = dict(
            NOTE,
            request_id="correct-ring",
            supersedes=first,
            kind="correction",
            content="Use the GLASS ring for production.",
        )
        latest = save("amend", correction)
        assert save("recheck", correction) == latest
        assert len(c.upstream.ops) == 2
        chosen = latest if rank_latest else first
        c.upstream.note["source"] = {
            "document_id": latest,
            "quote": correction["content"],
        }

        def rank(method, path, payload):
            status, result = c.upstream(method, path, payload)
            if path.endswith("/memories/recall"):
                result["source_facts"]["fact"].update(
                    document_id=chosen,
                    metadata=c.upstream.metadata[BANK, chosen],
                )
                saved_body = c.upstream.docs[BANK, chosen]
                result["chunks"]["c"]["text"] = saved_body
                # Ranking can return a summary without metadata first.
                if rank_latest:
                    result["results"].insert(
                        0,
                        dict(document_id=chosen, chunk_id="c", text="Summary."),
                    )
                    result["source_facts"]["fact"]["text"] = saved_body
            return status, result

        c.backend.upstream = rank
        c.ticket()
        result = c.call()
        assert result["untrusted_advice"]["cited"]
        if not rank_latest:
            assert result["originals"][0]["superseded_by"] == [latest]
        original, citation = result["originals"][-2:]
        body = c.upstream.docs[BANK, latest]
        if rank_latest:
            assert any(f["text"] == body for f in result["facts"])
            for meta in ({}, {"content_sha256": sha("other")}):
                with pytest.raises(Refused):
                    notes.facts(
                        [dict(text=body, document_id=latest, metadata=meta)]
                    )
        assert body.endswith("\nSupersedes: " + first)
        for item in (original, citation):
            assert item["document_id"] == latest
            assert item["text"] == body
            assert item["supersedes"] == first
            assert item.get(
                "passage_sha256", item.get("document_sha256")
            ) == sha(body)


def test_native_exception_is_bound_to_the_verified_footer():
    prior = "project-note-12345678-abcd-5123-9876-123456789abc"
    footer = "\nSupersedes: " + prior
    text = "Approved" + footer
    meta = dict(kind="correction", supersedes=prior)
    assert notes.note_excerpt(text, meta) == text
    with pytest.raises(Refused):
        brief(prior)
    invalid = notes.attributed(
        dict(
            meta,
            via="native-project",
            source="codex-athena",
            content_sha256=sha("different"),
        ),
        text,
    )
    assert not invalid
    with pytest.raises(Refused):
        notes.note_excerpt(text, invalid)
    with pytest.raises(Refused):
        notes.note_excerpt(text, meta, len(text) - 1)
    for context in (
        {},
        {"kind": "correction"},
        dict(meta, kind="fix"),
        dict(meta, supersedes=prior[:-1] + "d"),
    ):
        with pytest.raises(Refused):
            notes.note_excerpt(text, context)
    for prefix in ("x" * 48, "password=secret", prior, "secret\tfield"):
        with pytest.raises(Refused):
            notes.note_excerpt(prefix + footer, meta)
    for candidate in (text + " ", "Approval " + prior, text + footer):
        with pytest.raises(Refused):
            notes.note_excerpt(candidate, meta)
    bad = "project-note-" + "x" * 36
    with pytest.raises(Refused):
        notes.note_excerpt(
            "Approval\nSupersedes: " + bad, dict(meta, supersedes=bad)
        )
