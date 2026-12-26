# Native project memory on Athena

Start a **new interactive conversation in a registered folder**. Use the
ordinary client. Codex and Claude Code can check project evidence and save
an explicit note with permission. Antigravity can read. T3 uses its chosen
engine. There is one producer per conversation.

The integration uses the user-owned Hindsight authorization proxy and a
private Unix socket. It works independently of the signed Agent Hub service.
The optional [terminal launcher](MEMORY.md) and its HTTP routes are separate.

## What the agent gets

1. A user prompt in an eligible thread adds fixed guidance to consult
   `project_memory` for substantive work. A lookup remains a model decision.
   Prefix a prompt with `[private]` or `[no-memory]` to deny this route
   for the turn. Earlier messages and results remain in the client.
   The MCP server advertises a first-lookup instruction for Codex and
   Claude Code. It can arrive after the first model request and applies
   only when this turn’s hook offers memory. Claude Code can load the
   read tool up front through
   [tool search](https://code.claude.com/docs/en/mcp#scale-with-mcp-tool-search).
   The eligible Claude prompt hook also names the exact read tool and
   requests it before file or shell work, even for a brief question.
   This covers interactive Code Mode without relying on startup instructions.
   Private turns, opt-outs and unrelated chat should skip retrieval.
   Reuse evidence for a continuation it already covers.
   Catalog visibility confers no access. Startup sends no query, and
   retrieved text appears only in untrusted tool results.
2. `hindsight_recall` takes a short, nonsecret topic. Verify the relevant
   original passage, speaker, version and scope. A changed problem may
   warrant a new focused lookup. `hindsight_reflect` is a synthesis.
3. The first recall opens a bank-local Hindsight Session and requests
   Thoughts. A further eight distinct topics can refocus it. The Session
   receives assistant-authored topics. The adapter does not stream
   conversations, tool outputs or telemetry. An agent can still put
   sensitive material in a topic or note. Content filters are partial.
4. Continue working. A pending check can produce one fixed notice. After
   a relevant new notice, call `hindsight_status` once. This retrieves
   advice as untrusted tool data and checks the bank again. Hindsight
   may finish silently. Short tasks can end before a notice arrives.
5. Use `hindsight_retain` only for an authorized, enduring decision, fix,
   constraint or correction. Include a stable request ID, evidence and
   rationale. Corrections require the superseded document ID. Follow the
   normal client approval flow. Only a result with `stored=true` has
   matching document content, metadata and a valid source fact. To check
   an uncertain write, repeat exactly the same arguments in the same bank
   and principal. Never invent a new ID to force it through. Use a short
   request slug, one line per field and a short revision reference. Omit
   `supersedes` unless you are recording a correction.

The broker rechecks the project after waiting on another call and again
before handing off a save. The final bank check and authorization happen
before the ledger reserves the ID. A preflight failure therefore permits
a new authorized attempt. A lost response after submission remains
uncertain. An identical authorized call can check the existing operation
and document without sending another write. A correction marks the old
source as disputed in the same ledger transaction as the reservation.
Only a verified document and source fact complete the correction.

The native route sets `document=false`, `thoughts=true` and
`index_tool_output=false` per Session. A bank's default Thoughts setting
remains off so unrelated clients do not opt in. Explicit notes outlive
the Session. The host's logging, backups, provider and native client
histories have independent lifetimes.

## Trust and failure modes

| Check | Behavior |
|---|---|
| Workspace | Exact registered directory, owner, device and inode. Git roots require a matching canonical origin, common Git directory and worktree. A separately registered nested Git root takes precedence. Other nested repositories, links and unregistered checkouts fail closed. |
| Client | The kernel audit token, interpreter image, parent PID, creation time, path, team and signing identifier bind both hook and MCP calls. A same-user operator can run an approved client. This check cannot authenticate a human or protect against a hostile account owner. |
| Conversation | Fresh startup or a witnessed resume on the same workspace. A new audience always needs an empty thread. A fork may have copied native context before the hook runs. Delegated contexts, unknown resumes and Codex batch triggers are ineligible. |
| Operation | Per-turn, one-use pre-hook ticket bound to arguments, tool and native ID. Claude joins on the tool use ID. Antigravity requires a single pending match and cannot write. Client registrations and guidance alone never grant access. |
| Bank | Recheck the creation time, absence of aliases and settings against the private pins. No bank selector in the tool arguments. A mismatch disables the call. |
| Legacy tools | Enrolled client hooks deny ordinary `hub` and `agent_hub` calls to legacy Hindsight tools ending in `_dev` or `_shared`. This is an extra client guard. It cannot revoke grants on a separate Hub or protect clients with hooks disabled. |
| Failure | Optional hooks fail quietly. A refused tool returns an unavailable result. Stay in the project and check local evidence. Use a fresh thread after a proxy restart if there is no witnessed resume. |

### Interactive clients

Codex accepts the user thread source with `composer` (desktop), `remote_ios`
(phone), `user` or the older omitted trigger. A trigger is a classification.
It cannot establish identity or give a delegate permission. Keep the thread,
workspace, signed peer and one-use ticket checks. Reconnect, automation,
batch and unknown triggers remain ineligible. Claude Code follows its own
normal permission flow and matches the signed session and tool-use ID.

Exercise the actual labels in addition to app-server defaults. For an
ordinary-use check, open a new conversation with the normal profile in
an enrolled folder. Ask a substantive project question without naming
memory or a tool. Verify the matching source in the tool result. Record
separately any permission interaction, explicit recall or scripted call.
A tool appearing in the catalog cannot establish autonomous retrieval.
In Claude Code, distinguish searching for the tool from using it. Check
a fresh project question and a new topic in an ongoing conversation.
Match the actual tool result, active Session and response digest confirmed
by the signed client. Check whether file work preceded the lookup and whether
the answer used a source. A local model gateway uses ordinary tools even
with the [Code Mode](https://code.claude.com/docs/en/code-mode) setting on.
Test Code Mode separately in the interactive client. Keep its permission
rules in place and use only new questions and approved evidence.

### Local diagnostics

Use the installed program from the active user LaunchAgent on each Mac.
For example, in a POSIX shell on Athena use the following command.
Substitute `sh.slb.agent-memory` for the label on Yuu.

```sh
label=sh.slb.hindsight.authz
plist="$HOME/Library/LaunchAgents/$label.plist"
program=$(/usr/bin/plutil -extract ProgramArguments.3 raw "$plist") &&
    /usr/bin/python3 -I -B "$program" diagnostics
```

The read-only command shows the last 14 UTC dates. The next successful
increment prunes older dates from the private `diagnostics.sqlite` file.
Each row contains a UTC day, client, action, event and count. No identifiers,
paths, project names, prompts, arguments or results enter these counters.
No new telemetry is sent off the Mac. The counters are best effort. A
busy, damaged or unsafe file must never change a memory operation.

| Counter | What it establishes |
|---|---|
| `guidance_offered`, `ticket_issued` | The broker accepted the prompt or pre-hook. The model may still skip recall or encounter a permission check. |
| `opening_guidance` | First prompt offered guidance since startup or witnessed resume. The prompt hook can precede a later trigger denial. |
| `turn_recalled`, `turn_with_sources` | At most one confirmed recall and one confirmed result containing originals per turn. They can be different calls. |
| `opening_recalled`, `opening_with_sources` | The same receipt checks restricted to the opening prompt. These count neither distinct people nor effects on decisions. |
| `attempt` | A tool request reached the local MCP adapter and finished processing, including failures. |
| `trigger_denied`, `metadata_denied`, `workspace_unavailable` | A local check failed before contacting the broker. |
| `broker_negative`, `transport_error` | The broker replied negatively, or the exchange failed. A negative reply can include policy and upstream failures. |
| `broker_result`, `receipt_confirmed` | The broker produced a result, or the signed post-hook confirmed the exact result. |
| `active_session_read`, `recall_with_sources` | A read with a Session or a recall with original passages. These count calls. |
| `retain_verified`, `retain_unverified` | The returned save result had verified storage or lacked that proof. Repeating the same write can count again. |
| `notice_ready`, `thought_returned`, `thought_confirmed` | A notice became available, a result included cited advice, or a matching post-hook confirmed its receipt. None establishes a change of mind. |

Counts can span simultaneous conversations. They include verification
traffic and cannot identify which calls a user requested. Compare a
baseline with the next snapshot and corroborate it with the test client's
own events. An older MCP process can still be running after a deployment.
Use a fresh client and check its active command before diagnosing gaps.

#### Diagnosing a refusal

A signed client receives the same unavailable message for all denials.
On the Mac where it ran, compare the local `pre_denied_*` (before ticket
issuance), `call_denied_*` (tool invocation) and `post_denied` (receipt)
counters. Read them alongside `attempt`, `ticket_issued` and
`receipt_confirmed`. These aggregates cannot reconstruct a specific
request. Never replay a private or refused action to recover a count.

| Suffix | First thing to check |
|---|---|
| `no_session`, `wrong_peer` | Start a fresh conversation after a client or service change. |
| `closed_turn`, `wrong_turn`, `interrupted` | A blocked, superseded or ended turn cannot authorize a call. |
| `workspace` | Verify checkout, Git boundary, origin and directory pins. |
| `no_ticket`, `expired_ticket`, `used_ticket`, `ticket_mismatch`, `duplicate_ticket`, `ticket_limit` | Check the pre-hook, permission timing and exact invocation. Keep one-use tickets. |
| `invalid_input`, `write_policy` | Check the schema, nonsecret input limits and client role. |
| `conflict`, `rate_limit`, `backend`, `other` | Check the ledger, bank and service. A conflict can also indicate a pin mismatch. A remote server may collapse causes into a single refusal. |

#### Local OpenTelemetry

For an offline OpenTelemetry snapshot, add `--otlp` after `diagnostics`.
The command prints one line of OTLP JSON metrics on stdout. The gauge
`project_memory.daily_events` uses the UTC day start as its bucket timestamp
and only three labels, `client`, `action` and `event`. Today's counts are
partial. Keep the two Mac snapshots separate. Replace matching buckets on
refresh instead of adding them. An empty snapshot means no recorded rows.

Check coverage by comparing counts before and after a known eligible turn.
For example, `guidance_offered` without a new lookup `attempt` can mean the
client skipped retrieval. Other simultaneous work can change these counts.
This measures memory activity only. It enables no client tracing, creates no
receiver and sends nothing to the permanent Hermes archive.

For a live sample of native memory calls in ordinary clients, start
`/usr/bin/python3 -I -B "$program" diagnostics --trace 60` on that Mac.
Use 1–300 seconds. Ctrl-C ends the window early. The command prints one
OTLP JSON trace envelope when done, with up to 256 independent spans.
An idle window returns an empty envelope. An interrupted client, a full
queue or a call crossing the window boundary can leave a gap.

The observer opens only a temporary Unix datagram socket under the private
`trace.v1` directory. Existing paths block startup. The broker transmits
only fixed codes for client, memory action and outcome plus duration in
whole milliseconds. The observer rounds the end time down to a second and
generates fresh IDs. It adds no identifiers from the client or provider,
links to no parent spans, and saves no trace files. Redirection or another
collector changes that retention boundary. Other same-account processes
can inject samples, so never use these traces to establish authorization.

These spans time memory operations. They cannot show model requests or
unrelated tools. A successful save call can still lack storage proof.
Check `retain_verified` and `receipt_confirmed` separately.

Only calls accepted by the broker or reaching a recognized backend
failure qualify for a span. Earlier local denials remain in the aggregate
counters. Never route these diagnostics to a permanent archive by default.

#### Upgrades

A listener that refuses anonymous calls can still have no paired grants.
While the paired route is attached, the live broker publishes a private
`paired.ready` signal with its PID and the local socket's device, inode
and change time. Its presence alone grants nothing. Match the signal to
the running listener and socket, require anonymous denial, and check real
signed clients after an upgrade. A disconnected laptop is not evidence
that the database needs restoration.

### Late results

The synchronous post-hook confirms the actual tool response by digest.
An asynchronous Codex or Claude post-hook can start earlier. It waits for
that exact confirmation and checks readiness for at most 45 seconds.
Antigravity checks on later invocations in the same active turn. A separate
lock and short upstream timeout protect foreground calls. A probe works on
a copy of the sequence state. It cannot acknowledge or issue advice.

Only a verified citation can trigger a notice. The hook carries no retrieved
text, project name, document identifier or authority. A client can keep that
notice in history after interruption. Stop, a new prompt or expiry clears
the watch. A subsequent tool call must independently qualify. The next
authorized read acknowledges only the sequence previously confirmed in the
client's matching post-hook. The agent need not poll or send an acknowledgement.

### Lifetime

Turn tickets expire after 90 seconds, and a client call has a tighter
deadline. A Session lasts at most four hours. On idle expiry a still-live
client needs a new prompt. Exiting a client or ending a session retires its
binding. Stop closes a turn, so the next turn can continue the conversation.
The proxy checks abandoned clients about every 30 seconds. A daemon can
outlive the visible window. A stalled upstream can delay deletion.

Cleanup waits for in-flight operations, checks that document saving was
off and no turns were saved, deletes only the tracked temporary Session
and verifies absence. An ambiguous append or a changed bank remains
pending for review. Seven days is a server turn-retention fallback.
Keep the receipt ledger and its lock separate from database restores.
Reconcile resurrected sessions, bank pins, notes and corrections before
reopening a restored service. Avoid broad or prefix-based deletion.

## Operator guide

The default service remains the user LaunchAgent `sh.slb.hindsight.authz`.
It loads the installed HTTP handler and policy unchanged. The additional
local endpoint is reachable only through the account's private socket.
The privileged Hub process, device approvals, Hermes profiles and telemetry
collector need no changes. Never copy the stock HTTP authorization key
into an MCP profile, a hook, Git or the workspace registry.

The private directory is `~/.config/agent-memory` on Athena. Directories
are owner-only. Keep data files and the Unix socket at mode 0600.

| Path | Role |
|---|---|
| `policy.json` | Host, registered `Workspace.record()` objects, bank names and the exact write-enabled engine list. |
| `roots.json` | Same absolute root list for local visibility filtering. The broker rechecks identity. |
| `yuu-projects.json` | Optional operator inventory of Git projects present only on Yuu. It grants no local checkout or client access. |
| `approved/<bank>.json` | Bank creation timestamp. Keep the operator-only `.enroll` request and exclusive `.attempt` marker. They prevent reassignment and automatic second upserts. |
| `releases/<digest>/` | Reviewed, content-addressed Python runtime. The entry point runs under the system Python with `-I -B`. No checkout imports or package installation. |
| `diagnostics.sqlite` | Per-Mac daily aggregate counts for Codex and Claude Code. See [local diagnostics](#local-diagnostics). |
| `receipts.sqlite` | Session lifecycle, operation IDs, hashes, attribution, correction links and hashed native thread boundaries. Protect this metadata. |
| `backup/` | Original launch definition, managed hook sources and hashes for checking changes. Full user authentication profiles are excluded. |

### Verify and update

Use the locked project environment for tests. The deployed runtime must
also work with the system Python. Run the installed-client suite only on
an authorized host. Use disposable homes and local model fixtures.

```sh
.venv/bin/ruff check --no-cache .
RUN_NATIVE_MEMORY=1 .venv/bin/python -B -m pytest -q -p no:cacheprovider
git diff --cached --check
```

Compare `clients.native.config.artifacts(source)` with the reviewed
digest. Stage with `config.stage(source, home)` into a new private
directory. Verify every installed file and reject symlinks. Changing the
client digest changes the commands and requires a fresh Codex review.

1. Check that the production service, backup, pins and legacy HTTP
   protections are healthy. Verify that every local bank still has its
   private `.enroll` request. Startup checks the project digest when
   present and accepts the original local `{"create": "<bank>"}` format.
   Use the bound format for new banks. Quiesce users before restarting the
   proxy. A restart cancels outstanding bindings and starts cleanup.
2. Use `config.registration` and `config.mcp` for the target engine.
   Compare prior registrations exactly. For Codex and Claude,
   `upgrade_hooks` replaces only a reviewed suffix. Preserve unrelated
   hooks, ordering, permissions and concurrent user edits. Codex uses its
   user TOML and hooks file. Claude uses user-scope MCP and the user
   settings hooks. Antigravity uses its own hooks and MCP files. Inspect
   the actual T3 profile, which can link MCP and omit hooks.
3. The service argument sequence is `/usr/bin/python3 -I -B <entry> proxy
   <stock-handler> <stock-policy> 127.0.0.1 18891`. Change only the
   program arguments of the expected user LaunchAgent. Verify the
   resulting PID, new private socket, upstream health and unchanged
   unauthenticated denials. Plain proxy mode adds no HTTP route.
4. Review each Codex command individually in `/hooks`. Confirm the existing
   secret guard, eight memory entries, full matcher, timeout, async mode,
   source and content digest. Verify both Codex engines. Start fresh
   threads and check the expected bank, original source, opt-out, denied
   legacy call and cleanup. Use synthetic conflicting data for negative
   tests. Never write a test marker into a live project.

### Pause or roll back

For one turn use the private prefix. To suspend a deployment, stop new
project calls in the affected clients, preserve the receipt database
and let verified cleanup complete. Remove only the exact reviewed MCP
blocks and hook groups or restore the known prior release as a pair.
Leave unrelated hook trust and user settings intact. With the listener
idle, restore the matching user LaunchAgent from its verified backup and
check existing routes and callers. Re-review changed Codex commands. Keep
banks and durable notes intact unless retirement is explicitly approved.

## Pair a second Mac

The default `proxy` mode remains local. **Dotfiles alone do not enroll a
host.** The paired mode requires a separately approved deployment on each
Mac. It reuses the existing private HTTPS listener. It does not need a
new port, tunnel, broad Hindsight client or personal bank access.

```text
Yuu   signed agent → local hooks + MCP → private socket → local broker
                                                            │
                           one approved project operation over HTTPS
                                                            │
Athena   local clients → private socket → broker        paired route
                                             └──────┬───────┘
                                          same receipt ledger
                                         same pinned Hindsight bank
```

### Project boundaries

Inspect both working copies and their origins. A second clone can share a
bank only when individually registered with the same origin. Worktrees of
a common repository cannot be split across banks. Register each worktree
explicitly. A nested registered Git root wins even when its pin is stale,
so a failed verification cannot send that conversation to an outer bank.
The two reviewed flat dotfiles transports share a pairing fingerprint.
They keep different local pins. The separate gotsys URL has its own
identity. No general SSH alias expansion is performed.

For projects without an Athena checkout, use an owner-only
`yuu-projects.json` on Athena. Each row contains exactly a project
bank and its verified Git origin URL as `bank` and `origin`.
Use `{"create": "<bank>", "project": "<digest>"}` for its matching
one-time request. Keep both files for startup and cleanup. Only the
separately approved role list enables remote use. Keep the inventory and
creation pins even if reverting to local mode.

For unfiled conversations, register a dedicated non-Git workspace
on each Mac as its own bank. Do not register the home directory. Unknown
repositories inside this directory remain excluded. This bank has a
broader audience across topics. Use the private prefix for sensitive work.

On macOS, a process may have permission to inspect its current directory
without being able to obtain its name. If Codex encounters that specific
error, the MCP transport checks numeric identities for the current
directory and up to two parents. Only an exact match to the registered
non-Git project-unfiled root permits discovery. This covers the usual
date and conversation subdirectories. The check never lists directory
contents or accepts an environment-supplied path. Missing evidence or
an unverified Git boundary disables this route.

Discovery can finish before startup and grants no access on its own.
For each such call, the broker matches the local device and inode with
the exact path from the signed startup and pre-tool hooks on that thread.
It rechecks Git boundaries, the workspace and the unused turn-specific
ticket. The observed path stays in memory for that local context.

The registered hooks and MCP transport can be pinned to separate
compatible releases. When updating only the MCP transport and broker,
preserve reviewed hook hashes, verify the on-disk command fragments and
exercise the exact combination on each host.

### Authority and limits

On Yuu, the local broker checks the signed parent, registered worktree,
observed thread, turn, permission and argument-bound ticket. The first
approved operation asks Athena to open a short-lived handle. The broker
checks the returned role and project fingerprint before sending a topic
or note. A lookup starts a separate Session on the same project bank.
Git fingerprints derive from canonical origins. A non-Git pairing requires
the same explicitly approved absolute directory on both machines. Verify
each host's actual content and ownership independently. Neither a matching
name nor a matching URL alone proves that a checkout is trustworthy.

Athena authenticates a **scoped bearer** from Yuu's broker. It does not
inspect Yuu's process table. The local account and the broker are trusted.
Keychain keeps credentials out of dotfiles and profile JSON. It does not
defend against arbitrary code running with the user's Keychain permissions.
Someone with one bearer could exercise its role outside the broker. Each
bearer covers exactly one engine and project, with a server-side write
ceiling. Antigravity can only read. There is no personal, legacy, bank
creation, bank administration or raw upstream grant.

Only the precise `POST /memory/native/v1` path handles this credential.
No hook payload, path, turn ID, native thread ID or complete transcript
crosses the link. A lookup or note can still contain sensitive content.
Use ordinary TLS certificate and hostname verification. The client accepts
only the reviewed Athena Serve name on port 8890. It follows no redirects.
The account for each Keychain item binds the hostname and full grant.

Stop or a private turn blocks local delivery. The broker also sends a
revocation for an in-flight request. Network loss can delay revocation.
Athena enforces the original ticket deadline and caps operation duration.
A write already submitted may complete. Never assume a cancelled or
timed-out write failed. Check the original request ID and exact contents.
A lost open expires if never activated. Normal closure is asynchronous.
A disconnected client can leave a Session until expiry and the next
successful cleanup. The single Athena ledger coordinates deletion and
corrections for both hosts. Yuu's separate local ledger keeps thread
bindings. A foreground lookup never waits for a readiness probe.

### Deployment and rollback

1. Verify signed source and reviewed client and broker digests on each
   host. The original hook release can coexist with a later broker that
   preserves the wire protocol. Keep both snapshots. Generate hooks from
   their reviewed release. If Codex needs the directory identity check,
   generate its MCP command from the matching broker release. Other MCP
   clients can keep the original release. Check the exact files,
   permissions, trust hashes and existing guard on each Mac. Changing a
   hook requires renewed command review. A broker or transport change
   still needs signed source and an end-to-end compatibility check.
2. Use each Mac's own `Workspace.identify(...).record()` values. Never
   copy device or inode fields between Macs. Confirm registered roots,
   common Git directories, expected origins and matching
   [project identities](clients/native/remote.py) before issuing roles.
   Use `host = yuu` on the laptop with a fresh private receipts database.
   Never transfer an existing ledger, full profile or Keychain.
3. On Yuu only, use the system Python in an interactive login session
   with a verified copy of [pairing.py](clients/native/pairing.py) and its
   reviewed imports. Pass `enroll_yuu` the private directory, verified
   Serve hostname and exact approved list of `engine`, `bank`, `write` and
   `project` values. Each new random credential is read back from Keychain.
   Only hashes and roles appear in `pairing.attempt` and `athena.json`.
   A partial attempt requires inspection. Never retry blindly or replace
   an existing credential. Do not commit host manifests.
4. Verify the grant list against the approved projects on Athena.
   Install only that list as owner-only `yuu-grants.json` on Athena.
   Verify each client identity and its write ceiling. With the proxy
   idle, use the same service arguments as above, replacing only the
   reviewed broker entry and `proxy` with `proxy-with-yuu`. Keep the stock
   handler, policy, credentials, bind address and port. Deny anonymous,
   incorrect and legacy credentials at the paired route. Recheck legacy
   protections, health and a real Athena source before proceeding.
5. Start Yuu's local user service as
   `/usr/bin/python3 -I -B <broker-entry> yuu`. Check its private socket,
   the precise MCP entries and reviewed hooks. Test each enrolled client
   on the actual host. Verify a cross-host original, a private denial,
   project separation and cleanup. Use fixtures for test writes. Do not
   use a real bank as a scratchpad.
6. To revoke, first stop new paired requests on Athena by reverting to
   plain `proxy` under the reviewed idle-restart procedure. Keep the
   receipt ledger and pins. Stop Yuu's local broker, remove only the
   verified registrations if needed, and recheck unaffected clients and
   deletion receipts. Inspect interrupted writes. Retire credentials only
   with explicit approval after reference checks. Do not delete the
   projects or the retained decisions.

See [protocol](clients/native/protocol.py), [broker](clients/native/broker.py),
[identity](clients/native/peer.py), [backend](clients/native/backend.py),
[bank checks](memory_proxy/banks.py), [note verification](memory_proxy/notes.py)
and [race tests](tests/test_native_notices.py).
