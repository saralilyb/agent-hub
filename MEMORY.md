# Optional single-task terminal launcher

For a normal interactive thread on Athena, use
[Native project memory](NATIVE.md). This page covers the separate
read-only workspace launcher, including its own flags and grants.

Start with one reviewed project on one machine. Each launch creates a new,
single-task conversation. Its project files are read-only. The default
memory permission lets the agent check decisions and sources. Add
`--allow-notes` for a task where the agent may record a decision, constraint,
verified fix or correction. Ordinary client launches keep their existing
settings.

This is an optional integration with Hindsight 1.4.1. Enabling it needs
three coordinated releases. The Hub adds four tools, the authorization
proxy gains the session and document protocol, and a trusted launcher
connects one client. Each component must come from a verified revision.
Installing only the Hub modules enables no memory by itself.

## What the person at the terminal sees

From the exact registered root, use a private interpreter from the
verified checkout. Here `RELEASE` points outside the project being read.
Supply only this launcher's Hub and issuer credentials through the
machine's credential manager. The first command below needs neither.

```sh
"$RELEASE/.venv/bin/python" -I -B "$RELEASE/agent_memory.py" check codex
"$RELEASE/.venv/bin/python" -I -B "$RELEASE/agent_memory.py" run codex
"$RELEASE/.venv/bin/python" -I -B "$RELEASE/agent_memory.py" run claude --allow-notes
```

The prompt names the principal, bank and modes before accepting a single
short line of up to 700 characters. Use a task description suitable for
the configured model and the entire bank. Keep secrets, quoted messages,
paths, file contents and command output out of the prompt. The program
refuses redirected input. `Ctrl-C` stops the task. A trusted foreground
terminal establishes how the prompt arrived. It cannot identify a person.

With live advice on, the proxy sends that line and up to eight distinct
short lookup topics to this bank's Session. It explicitly enables
Thoughts and disables automatic document saving and tool indexing.
Hindsight still processes and temporarily stores those messages. An
authorized model may see other evidence in that bank. No background
collection runs between tasks. A short task can end before a Thought
arrives. A late suggestion can appear only on the terminal. There is no
replay into the next task.

- `--no-live` keeps the opening lookup and explicit memory tools, without
  creating a Session or requesting Thoughts.
- `--no-diagnostics` disables optional local trace summaries for this
  launch. The default configuration already leaves them off.
- `--read-only` makes the default explicit. Files remain read-only even
  with `--allow-notes`. Only the memory note receives per-task permission.
- Ordinary clients can have their own native memory hooks. Check those
  separately. Their own history and diagnostics settings still apply.

## Authority and data flow

```mermaid
flowchart TB
  U[Foreground prompt in registered root] --> L[Trusted launcher]
  L --> C[Fresh Codex or Claude process]
  C -->|Private stdio| L
  L -->|Principal and task grant| H[Agent Hub]
  L -->|Bound topic, receipt, close| P[Authorization proxy]
  H -->|Dedicated service key and caller policy| P
  P -->|One pinned bank| B[Hindsight]
  B -->|Passages and proposed advice| P
  P -->|Verified evidence| H
  H --> L
  L -. Optional counts .-> D[Private local summaries]
```

The launcher owns the credentials. The MCP subprocess sees a temporary
socket path. The broker checks the peer PID and its parent. The server
requires a separate issuer for each host, engine, principal and bank.
The issuer opens a fresh native task ID once. The broker must also
authenticate to the Hub and send its ephemeral grant. No model-facing
tool accepts an identity, bank name, permissions or session controls.

| Tool | Successful result |
| --- | --- |
| `hub_whoami` | Effective identity and grants. The first native handoff includes the opening evidence |
| `hindsight_recall` | Facts and available original passages. Check the source before a consequential step |
| `hindsight_reflect` | A synthesis and supporting facts. Verify it through recall |
| `hindsight_retain` | A stable operation and document ID. Only `stored=true` confirms matching text, metadata and extracted source facts |

Notes name the authenticated agent as author. A retry must use identical
arguments and the same request ID. An ambiguous response produces a visible
uncertain receipt. Inspect the operation and document before taking further
action. Upper limits count unique operations, including uncertain attempts.
The tighter of the proxy and Hub limits wins. A status lookup is free.

A correction supplies `kind="correction"` and the old `supersedes` document
ID. The proxy verifies the old document in that bank, preserves it, and
links a verified replacement in the receipt database. Recall marks the
prior source, follows up to four missing replacements and flags conflicts
or unresolved links. Treat stale facts, absent sources and contradictory
rules as unresolved. The index covers corrections verified through this
proxy. It cannot reconstruct every historical change or guarantee that a
synthesis uses the current rule.

A suggestion is untrusted. The proxy checks its quotation against the
source document, expands short, hash-matched Hub notes and withholds
known superseded advice. The native broker checks the exact returned
object before acknowledging handoff. Terminal display also counts as
handoff. Missing or unsuitable sources can be skipped before the next
verified suggestion. The upstream acknowledgment is cumulative. It
provides no evidence of endorsement, comprehension or action.

## Enrollment and release

1. Review the signed revision, native binary digests, trusted project
   contents, model providers and backup policy. Pin the existing proxy
   script and release together under the operator's controls. Use the
   locked Python environment. Preserve the current Hub service, proxy
   invocation, listener, credentials, configs and backups for rollback.
2. Use a fresh project bank unless the entire existing corpus is eligible.
   Under exclusive maintenance, provision it with the operator command
   below. A PUT can update an existing bank. The helper refuses a prior
   ID, an alias or an incomplete inventory. After interruption use
   `verify-bank`, inspect exactly what exists and reconcile manually.
   Never repeat an uncertain creation. No client receives this privilege.
3. Prepare the three examples below outside the checkout. Use independent
   random 32-byte secrets represented as 64 lowercase hexadecimal
   characters. Store the SHA-256 digest of the ASCII token wherever a
   digest is requested. Never put a token in command arguments or a
   committed file. Keep the upstream key in the existing proxy policy.
4. Use a private, independently backed-up directory for the receipt
   database. Run `init-ledger` exactly once in a new installation.
   Missing, invalid and already locked ledgers fail closed.
5. Validate the complete Hub configuration. Preserve the old `api_key`
   while legacy principals need their tools. Keep unrelated groups and
   approval policy unchanged. Use a separate memory-only principal until
   migration. A bound principal cannot also have standing or requestable
   legacy memory tools.
6. Exercise the operator path on a spare loopback listener with disposable
   data. Then use the authorized release path for each component. Verify
   the stock routes, health, one foreground identity receipt, an attributed
   write and cross-client source lookup, wrong-bank refusal, cancellation
   and cleanup before enrolling the next root. Enable only tested clients.

### Operator commands

Run the operator commands from a trusted shell. `STOCK` identifies the
installed authorization proxy module, `POLICY` its existing private policy,
`SETTINGS` the new private proxy file and `LEDGER` an absolute database path.
The module must expose `load_policy(path)` and `Handler`. The existing
policy must use a keyed, loopback HTTP upstream. The wrapper keeps the
legacy handler and binds only on IPv4 loopback.

```sh
PY="$RELEASE/.venv/bin/python"
ENTRY="$RELEASE/agent_memory.py"
"$PY" -I -B "$ENTRY" proxy --help
"$PY" -I -B "$ENTRY" proxy verify-bank "$STOCK" "$POLICY" project-example
```

These separate actions require an approved deployment window. Create
only a confirmed absent bank. Copy the exact returned ID and creation
timestamp into `reviewed_banks` after reviewing its audience.

```sh
"$PY" -I -B "$ENTRY" proxy create-bank "$STOCK" "$POLICY" project-example
"$PY" -I -B "$ENTRY" proxy init-ledger "$LEDGER"
"$PY" -I -B "$ENTRY" proxy serve "$STOCK" "$POLICY" "$SETTINGS" "$LEDGER" --port 18891
```

- [Hub example](examples/memory-hub.example.toml) has a disabled principal
  and references a new service key. Merge the settings into the existing
  configuration. Keep the principal disabled until verification.
- [Proxy example](examples/memory-proxy.example.json) has an expired issuer.
  Use unique digests, a short explicit Unix expiry in seconds, matching
  host and principal, and the actual bank creation time. The wrapper checks
  inventory, aliases and effective configuration on each upstream operation.
  It refuses a replaced bank. Stop launches during administrative changes.
- [Client registry](examples/memory-client.example.toml) goes in
  `~/.config/agent-hub/memory.toml`. Use private directories with mode 0700
  and files with mode 0600. Resolve every path. Use a separate empty home
  and engine profile per registration. Sign in normally in that dedicated
  profile. Never copy account credentials, plugins, history or settings
  from the normal client. Pin the actual executable, including after an
  update. Configure only private HTTPS endpoints or literal loopback HTTP.
  The host matches the local short hostname in lowercase.

For Git, use the canonical host and repository path without `.git`.
The local origin must match exactly after normalization. A non-Git root
has `origin = ""` and no enclosing repository. No nested enrolled roots,
cross-bank profile reuse or alternate bank for another engine at the
same root. A second clone of the same origin can use its project bank.
Separate non-Git roots may use deliberately selected `--mode workbench`
or `--mode shared` only after whole-bank review. The helper cannot create
`shared`. Its legacy settings may be incompatible. Leave personal capture
on its existing route unless separately qualified.

### Shutdown and recovery

Close denies new work, deletes only this launcher's unsaved Session,
and verifies absence. The maximum grant lifetime is four hours. Native
tasks time out after 30 minutes. The wrapper checks cleanup on startup and
roughly every minute. A timeout followed by a missing row can mean a late
write. Investigate a pending receipt until resolved. A bank's seven-day
turn policy cannot substitute for explicit cleanup.

Stop the wrapper before restoring. Keep the restored server isolated.
Use the current independent ledger and reconcile every previously
submitted Session. A missing or stale ledger requires operator review.

```sh
"$PY" -I -B "$ENTRY" proxy restore-check "$STOCK" "$POLICY" "$SETTINGS" "$LEDGER"
```

A clean check requires zero pending deletes and no remaining reserved
session IDs in reviewed banks. Unknown rows are quarantined. Also verify
restored notes and the separate receipt database against their backups.
The restore check does not recover document changes. Never reinitialize
a missing ledger to make this check pass.

To roll back, stop launches and delivery, disable the new principal,
drain pending receipts, revert the proxy invocation and restore the
previous verified Hub version and configuration. Preserve evidence and
receipts. Revocation stops future calls. It cannot retract data already
sent, stop an accepted retain or erase an existing backup.

## Limits and verification

This targets trusted foreground CLI tasks. It does not cover app-server
forks, resumed sessions, remote desktop, mobile, background jobs or
hostile processes running under the same OS identity. The broker's input
guards reduce obvious mistakes. They cannot reliably detect sensitive
prose or prove the origin of model-generated text. Whole-bank review and
a trusted task remain essential. A receipt database contains IDs,
digests, bank names and timestamps. Protect it as sensitive metadata.

[Hermes qualification](clients/hermes/README.md),
[optional native diagnostics](clients/telemetry/README.md) and
[other client checks](clients/other/README.md) operate independently.
No telemetry feeds memory. No global exporter or plugin setting changes
when this code is installed.

Run the standard test suite and lint checks described in the README.
The additional opt-in test runs installed native clients with temporary
empty profiles, loopback synthetic model endpoints and a fake final
Hindsight API. It needs both binaries on PATH.

```sh
RUN_NATIVE_MEMORY=1 uv run --frozen pytest -q tests/test_memory_stack.py
uv run --frozen python hub.py check --config examples/memory-hub.example.toml
```
