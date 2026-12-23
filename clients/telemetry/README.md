# Optional coding diagnostics

This module listens for one foreground Codex or Claude child and returns
a small JSON summary. It opens a temporary loopback port only when the
trusted launcher opts in. It sends nothing to the Hub, Hindsight or
another collector. Existing tracing infrastructure runs independently.

## Integration

Use the verified engine, host label and launcher from the launcher's
registration. Allow a version only if the launcher checked it. Pass
`None` as `trace_endpoint` to keep these diagnostics off.

```python
from clients.memory import engines
from clients.telemetry import capture

with capture(host="workstation", engine="codex", launcher="cli") as trace:
    answer = engines.run("codex", trace_endpoint=trace.endpoint, **task)
summary = trace.report()
```

The [engine adapter](../memory/engines.py) uses a restricted environment.
It calls `launch_options` to generate a fixed list of Codex arguments or
Claude environment variables. Keep host-wide settings, ambient trace
headers, exporter credentials and proxies out of this path. Suppress
logs, metrics, user prompts and tool output. Verify effective settings
on managed machines before enrolling them.

Both clients can pass trace identifiers to other parties. Consider
whether that correlation is acceptable. In local tests Codex sent a
traceparent header to the synthetic HTTP provider when enabled. Claude
omitted it for the synthetic custom base URL. Its normal provider and
some subprocesses can receive trace context. See the
[Codex export settings](https://learn.chatgpt.com/docs/config-file/config-reference)
and [Claude trace propagation rules](https://code.claude.com/docs/en/monitoring-usage#traces-beta).

## What reaches disk

The default receiver keeps no files. Native OTLP JSON can contain paths,
identifiers and private attributes, even with prompt logging disabled.
The receiver discards raw content in memory. It salts trace and span IDs
per launch, uses them to deduplicate and verify parents, then drops the
graph on close. Only launcher labels and aggregate numbers leave the
receiver. Random routes reduce accidental cross-talk. Local processes
that can observe the endpoint could inject misleading counts. Never use
these diagnostics for identity, approvals, billing or evidence of an
agent's authority.

`save_summary(directory, summary)` is optional. Use a dedicated, existing,
canonical directory owned by the operator with mode 0700. First verify
backup exclusion and a working call to `prune_summaries(directory)`
from existing maintenance during idle periods. Each write also prunes
this module's summary files aged 30 days or more. Without maintenance,
an idle directory can retain older summaries. No job is installed.
Keep the directory outside any permanent trace archive or checkout.

## Weekly report

From the trusted checkout, run `python -m clients.telemetry DIRECTORY` or
call `weekly_digest(directory)`. It reads the last seven days of this
receiver's saved summaries without pruning or scheduling work. It groups
launches by host, engine, launcher and checked version. `no_events` and
`no_turn` count recorded launches lacking a recognized event or turn.
A missing summary is invisible, so compare against known launches.
Duplicate rate uses accepted input spans. Rejection rate uses batches.
A null rate means no observations. Check the invalid file count before
interpreting the totals.

## Reading the counts

- Compare receipts to known activity. A zero count means no matching
  span was observed. Check `rejected`, `last_seen` (Unix seconds),
  `duplicates` and the linked counts before trusting coverage. A link
  requires a parent chain to a known turn in the same trace. Unrecognized
  wrapper spans contribute only linkage and the `filtered` count.
- `turn_ms`, `model_ms` and `tool_ms` sum per-span whole milliseconds.
  Work can overlap. Codex model timing measures opening the stream.
  [The request span](https://github.com/openai/codex/blob/rust-v0.179.0/codex-rs/core/src/session/turn.rs#L3310-L3324)
  sits above HTTP and WebSocket transport selection. Codex token totals
  come from turns. Claude contributes per-request totals and flags later
  attempts when reported. Compare token coverage via `token_samples`.
- The local Codex 0.179.0 CLI emitted unset status for both exit 0 and
  exit 7. Both count as unknown. Claude Code 2.1.356 distinguished a
  successful read from a missing file. Tests with a synthetic provider
  and MCP tool showed a turn with two linked model requests and one
  linked tool in both CLIs. Disabled controls produced no receipts.
- Inputs are limited to 4 MiB and 4,096 spans per batch, and 131,072
  unique spans per launch. Duplicate exports count once. A conflicting
  recognized retry or malformed selected field rejects the batch.
  Recheck the exact executable after updates. Only standalone CLI
  execution has been exercised. Launcher labels for desktop, app-server
  and T3 describe the source when independently verified. Antigravity
  lacks a verified tool signal here and cannot opt in.
