# Check T3 and Antigravity Hub routing

Run `python -m clients.other.preflight` from the trusted Hub checkout,
using its locked environment. It reads one JSON projection on stdin. It
never opens client settings, launches a provider, calls the Hub or enables
memory. Use one projection per execution host, launcher and provider.
Supply only these fields. Keep settings, prompts, credentials, arguments,
logs and full tool responses out of the input.

```sh
python -m clients.other.preflight <<'JSON'
{
  "expected": {
    "launcher": "t3", "engine": "antigravity", "host": "athena",
    "principal": "t3-athena", "bank": "workbench"
  },
  "registrations": [
    {"source":"t3","name":"agent_hub","transport":"stdio","principal":"t3-athena"},
    {"source":"profile","name":"agent_hub","transport":"stdio","principal":"antigravity-athena"}
  ],
  "whoami": null
}
JSON
```

This synthetic collision should return 1 and flag `profile_shadows_t3`.
Use an independently verified launcher registration for `expected`.
Include all enabled Hub candidates before name filtering, including aliases,
plugins and inherited provider entries. `source` means T3 injection or the
provider profile. Use `null` for absent identity evidence. Otherwise project
only the five identity fields above plus `live` and `grants` from a bound
`hub_whoami` receipt. An unbound bridge or an inventory alone cannot
demonstrate delivery. The checker accepts a read-only rehearsal with
`live: false` and exactly the three read tools in
[engines.py](../memory/engines.py).

Exit 2 means invalid input. Exit 1 means missing evidence or conflicting
routes. Exit 0 means the projected routing checks passed. Every result
keeps `foreground_eligible` false. This checker cannot authenticate its
input or discover an omitted registration. Even same-name stdio overrides
need a single proven owner. Check T3 Codex for mixed transports and T3
Claude for both `hub` and `agent_hub`. Keep T3 telemetry off.

## What still needs verification

- The installed T3 launcher pointed to 0.1.18-nightly.20261221.6587.
  The packaged code still links Antigravity user config and filters
  injected names that overlap the profile. Verify the source profile
  and plugins at enrollment. Changes to a generated link can disappear.
  This inspection does not establish current live registrations.
  (High, installed `linkAntigravityUserConfig` and
  [T3 provider](https://github.com/pingdotgg/t3code/blob/main/apps/server/src/provider/acp/AntigravityAcpSupport.ts)
  `withoutProfileMcp`, [Google MCP settings](https://antigravity.google/docs/mcp/).)
- In disposable homes, agy 1.6.1 accepted ACP initialization. Both default
  and `--process-per-session` returned authentication required (-32000)
  on `session/new` before the synthetic stdio server started. No prompts
  were sent. Repeat with an authorized disposable account before relying
  on MCP child identity or tool delivery. (High, isolated local probe,
  [ACP session setup](https://agentclientprotocol.com/protocol/v1/session-setup).)
- Require one trusted producer, a fresh unparented native conversation,
  a witnessed human action and a credential-free bridge tied to that
  conversation. Reject unattended jobs and synthetic user turns. Verify
  delivery, isolation, cancellation and absence of raw retention before
  exposing bound tools. Verify safe advice display separately.
