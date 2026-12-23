# Qualify a Hermes memory provider

These operator checks work in a **disposable profile and empty test bank**.
They install nothing and give the Hub and the agent no operator permissions.
They do not change the current updater or any running profile.

Keep the present capture route until the approved catalog, managed
dependencies and a trusted chat adapter are all ready. The [2.1.3
provider](https://github.com/hindsightai/hindsight/blob/integrations/hermes/v2.1.3/hindsight-integrations/hermes/__init__.py)
enables Sessions by default and can fall back to per-turn saves. It sends
the first prompt before final speaker information arrives. Its disabled
tool output setting still allows URLs in arguments. It can replay a previous
profile's pending work during initialization. A change in a shared plugin
directory affects other profiles too.

## Updater integration

The foreground `qualify` function exercises the staged provider using its
actual turn and recall APIs. Use it from the operator side of an updater.
It never installs a package or enables a profile. Give it an independently
reviewed Python environment, Hermes source tree, plugin directory and
catalog pin. Include the existing Iris, Sayaka and Puck plugin paths in
`protected` where installed. Use absolute paths as strings. Pin metadata
can detect drift. The managed catalog and review establish trust.

Provision a fresh Hindsight 1.4.1 lab bank named `hermes-check-` plus 24
random lowercase hex digits. For Sessions, set the bank defaults
`session_index_tool_output=false` and `session_drop_saved_turns=false`.
[SessionOptions](https://github.com/hindsightai/hindsight/blob/integrations/hermes/v2.1.3/hindsight-integrations/hermes/sessions.py#L48-L61)
omits both options. The [server](https://github.com/hindsightai/hindsight/blob/v1.4.1/hindsight-api-slim/hindsight_api/engine/sessions/models.py#L111-L120)
ordinarily indexes tool output.

Bind a separate `http://127.0.0.1:PORT` endpoint to this disposable bank.
Keep credentials out of the provider and restrict network access to the
fixture. Start with no staged backlog. Each provider runs in a fresh
subprocess with an empty home. Its Python audit hook catches accidental
connections to other hosts. Treat all executed code as trusted.

The operator's bounded `call(method, path, None)` returns
`(status, decoded_json)` on this same bank. It only receives GET requests
for stats, sessions, turns, documents and memory units by document.
Require unambiguous 404s for missing documents. A gateway hiding access
errors behind a 404 cannot verify absence.

```python
from clients.hermes.updater import Runtime, qualify

candidate = Runtime(
    python=managed_python, source=hermes_source, plugin=staged_plugin,
    protected=tuple(existing_plugin_dirs),
    reviewed_sha=approved_catalog_sha, release="2.0.0",
)
receipt = qualify(
    call, runtime=candidate, bank=empty_test_bank, endpoint=lab_url,
    legacy=True, idle_seconds=600, grace_seconds=180,
)
```

Run once for each intended mode and profile in a new bank. Use
`legacy=True` with 2.0.0 or 2.1.3 for per-turn rollback. Sessions requires
a catalog-approved 2.1.3 and `legacy=False`. Do not promote on an exception
or an inconclusive result. Read back the exact target before retrying an
uncertain write. Dispose of the isolated fixture separately.

- The legacy check sends synthetic text without prefixes, verifies the
  provider's labels and bare document ID, and runs a fresh recall without
  saving a second turn.
- The Sessions check supplies both labels **as part of a synthetic
  fixture**. It checks the provider's startup document ID, speaker labels,
  flags, tags, scope and exact turns. Both modes require the marker and
  human name in a valid source fact. The [save watermark](https://github.com/hindsightai/hindsight/blob/v1.4.1/hindsight-api-slim/hindsight_api/engine/sessions/service.py)
  can advance before extraction finishes.
- A fresh Sessions conversation proposes a different code. The original
  code must return through the recall tool and a literal quote from the
  original document in the provider's rendered prefetch output. The test
  polls for up to 60 seconds to observe asynchronous delivery. It does
  not measure whether a person would have seen the advice in time. Review
  its meaning separately.
- That second Sessions conversation has saving off. Verify absence over
  the actual idle period plus worker allowance. Both modes require exactly
  one document overall. Check the lab gateway for unexpected requests
  including alternate banks, tool writes and retries.

For a provider-independent server test, `canary.new_probe(bank, save=...)`
builds the fixed fixture. An operator sends its `payload` to its `path`
once, then calls `canary.verify(call, probe)`. These server checks do
not establish delivery to Hermes.

## Why live capture stays on the existing route

The installed Hermes gateway commits the native profile, platform, chat,
thread and sender as a principal. The reliable integration point is the
claim of that committed event, before the provider can send a prompt
(high, `gateway/session_authority.py::_admit_native` and
`gateway/session_ingress.py::execute_admission` in the Hermes source).

I found no supported provider hook linking that principal to the exact
current human turn. The messaging dispatch hook runs before authorization.
The post-admission hook runs before commit and receives a source projection
without the bot flag. The memory callback accepts author labels that can
also originate in API request bodies. An admission ID alone cannot resolve
a mixed batch, resumed execution, fork or redirected message
(high, `gateway/run_inbound_hooks.py::_hm_post_admission_consume`,
`gateway/run_inbound_consumer.py::run_post_admission_hook`,
`gateway/session.py::SessionSource.to_dict`,
`gateway/platforms/api_server.py::_request_turn_author`,
`agent/turn_context.py::_memory_turn_start_and_prefetch`).

Before enabling personal Sessions, require a trusted signal from the
claimed turn tying one authorized direct sender to the owning profile,
session, generation, event ID and filtered original text. Reject delegated,
mixed, bot, internal, fork and background inputs. Apply the same decision
before the first prompt, turn completion, checkpoints and fallback writes.
Test interruption, compression, concurrent chats, resume, restart, expiry
and rollback separately. Keep Puck isolated and only one capture owner.

Run `python -m pytest -q tests/test_hermes*.py` in the locked Hub
environment. The tests require no live provider or server.
