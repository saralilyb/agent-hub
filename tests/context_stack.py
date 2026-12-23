"""Synthetic credentials, loopback-only Hub and scoped proxy for tests."""

import secrets
import threading
import time
from contextlib import asynccontextmanager
from http.server import BaseHTTPRequestHandler
from types import SimpleNamespace

from test_hindsight_tools import mcp
from test_hub import hub

from clients.memory.engines import TOOLS
from memory_proxy.gateway import Gateway
from memory_proxy.guards import sha
from memory_proxy.ledger import Ledger
from memory_proxy.loopback import ThreadedLocalHTTPServer
from memory_proxy.server import handler

BANK = "project-cedar"
ALTERNATE = "project-quartz"
TOPIC = "Which ring should be used for the Otter release?"
NOTE = dict(
    request_id="decision-otter-001",
    kind="decision",
    content="Otter releases in production must use the WINCH ring.",
    rationale="The former RIVER ring is restricted to sandbox builds.",
    evidence="Approved release checklist revision 32.",
    supersedes=None,
)


def token():
    return secrets.token_hex(32)


def binding(engine, bank):
    return dict(
        engine=engine,
        principal=f"{engine}-athena",
        host="athena",
        bank=bank,
        launcher="cli",
        live=True,
        write=True,
        expires=int(time.time() + 86400),
    )


def settings():
    hub_tokens = {engine: token() for engine in ("codex", "claude")}
    issuers = {
        (engine, bank): token()
        for engine in hub_tokens
        for bank in [BANK, ALTERNATE]
    }
    service = token()
    config = {
        "service_sha256": sha(service),
        "issuers": {
            sha(key): binding(*identity) for identity, key in issuers.items()
        },
        "retains_per_hour": 3,
    }
    return SimpleNamespace(
        hub_tokens=hub_tokens, issuers=issuers, service=service, config=config
    )


def hub_config(root, tokens, url):
    return {
        "hub": {"state_dir": str(root)},
        "hindsight": {
            "url": url,
            "context_key": "env:CONTEXT_TEST_KEY",
            "timeout": 65,
        },
        "groups": {
            "memory-read": {"access": "read", "allow": list(TOOLS[:3])},
            "memory-write": {"allow": [TOOLS[3]]},
        },
        "agents": {
            f"{engine}-athena": {
                "token_sha256": sha(key),
                "groups": ["memory-read", "memory-write"],
                "memory_banks": [BANK, ALTERNATE],
            }
            for engine, key in tokens.hub_tokens.items()
        },
    }


@asynccontextmanager
async def stack(
    root, monkeypatch, upstream, base=BaseHTTPRequestHandler, *, options=None
):
    root.chmod(0o700)
    keys = settings()
    ledger = Ledger(root.resolve() / "receipts.db", create=True)
    gateway = Gateway(keys.config, ledger, upstream)
    monkeypatch.setitem(hub._SECRETS, "CONTEXT_TEST_KEY", keys.service)
    with ThreadedLocalHTTPServer(
        ("127.0.0.1", 0), handler(base, gateway)
    ) as listener:
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{listener.server_port}"
            config = hub_config(root, keys, url)
            config["hindsight"].update(options or {})
            async with mcp(hub.build(config)) as endpoint:
                yield SimpleNamespace(
                    hub=endpoint,
                    proxy=url,
                    keys=keys,
                    gateway=gateway,
                    ledger=ledger,
                )
        finally:
            listener.shutdown()
            thread.join()
            ledger.close()


class Server:
    """Minimal API record/replay at the final Hindsight boundary only."""

    def __init__(self):
        self.calls = []
        self.docs = {}
        self.metadata = {}
        self.sessions = {}
        self.ops = {}
        self.lost = False
        self.status = "completed"
        self.marker = "Use WINCH for production."
        self.note = {
            "seq": 1,
            "text": "Unverified suggestion.",
            "number": 1,
            "source": {"document_id": "source", "quote": self.marker},
        }
        self.ack = 0

    def __call__(self, method, path, data):
        self.calls.append((method, path, data))
        bank, route, *parts = path.removeprefix("/v1/default/banks/").split("/")
        key = parts[0] if parts else ""
        if route == "sessions":
            if method == "DELETE":
                self.sessions.pop((bank, key), None)
                return 200, {}
            if method == "GET":
                if (bank, key) not in self.sessions:
                    return 404, {}
                return 200, dict(
                    session_id=key,
                    message_count=1,
                    settings={"document": False},
                    saved_turn_count=0,
                )
            if data.get("messages"):
                self.sessions[bank, key] = data
            self.ack = data.get("acked_thought", self.ack)
            notes = [self.note] if self.note and not self.ack else []
            return 200, {"thoughts": notes, "checking": False}
        if route == "documents":
            text = (
                self.marker if key == "source" else self.docs.get((bank, key))
            )
            if text is None:
                return 404, {}
            return 200, dict(
                id=key,
                bank_id=bank,
                original_text=text,
                document_metadata=self.metadata.get((bank, key)),
                updated_at="2026-12-20",
                content_hash=sha(text),
            )
        if route == "operations":
            if key not in self.ops:
                return 404, {}
            return 200, dict(operation_id=key, status=self.status)
        if route == "reflect":
            return 200, dict(
                text="Inference",
                based_on={
                    "memories": [
                        {
                            "id": "fact",
                            "text": self.marker,
                            "trace": "DO_NOT_SHOW",
                        },
                    ]
                },
            )
        if route == "memories" and key == "recall":
            text = self.marker if bank == BANK else "Choose TIDE."
            return 200, dict(
                results=[
                    {
                        "id": "obs",
                        "text": "Summarized.",
                        "trace": "X",
                        "source_fact_ids": ["fact"],
                    }
                ],
                source_facts={
                    "fact": {
                        "id": "fact",
                        "text": text,
                        "chunk_id": "c",
                        "document_id": "d",
                    }
                },
                chunks={"c": {"id": "c", "text": text, "truncated": False}},
                trace="DO_NOT_SHOW",
            )
        if route == "memories" and key.startswith("list?"):
            doc = key.split("document_id=")[1].split("&")[0]
            return 200, {
                "items": [
                    {"id": "real", "document_id": doc, "fact_type": "world"},
                    {"id": "foreign", "document_id": "other"},
                ]
            }
        if route == "memories" and not key:
            op = data["operation_id"]
            assert op not in self.ops
            self.ops[op] = data
            (item,) = data["items"]
            self.docs[bank, item["document_id"]] = item["content"]
            self.metadata[bank, item["document_id"]] = item["metadata"]
            if self.lost:
                raise TimeoutError
            return 200, {
                "success": True,
                "bank_id": bank,
                "operation_id": op,
                "async": True,
                "items_count": 1,
            }
        raise AssertionError((method, path))
