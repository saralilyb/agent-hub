# Approval device protocol

The device listener exposes only `POST /approvals/{operation}`. Devices use
HTTPS and check the server against the exact host and port from `pair.json`.
When `pin` is present, the device checks the SHA-256 fingerprint of the leaf
certificate and evaluates Apple server trust with that certificate as its
anchor. When `pin` is omitted, the device uses Apple system TLS trust. An
empty pin is invalid. Both modes refuse redirects.

A Watch with its own `pair.json` uses a direct HTTPS session to read pending
requests and submit signed decisions. Watch builds with no local invitation
file can still relay through the paired iPhone app. The phone never handles
Watch private keys.

## Enrollment

For a self-signed pilot certificate, set `PILOT_TLS_DEFINE = PILOT_TLS_HOST=<IPv4 address>`
in the iOS project's private `Local.xcconfig` and rebuild. Use the same address
as the invitation. The iOS and watchOS targets scope their App Transport Security exception
to that address so its URLSession delegate can use the invited certificate as
a trust anchor.

The operator runs `tests/pilot_pair.py DIRECTORY HOST OUTPUT` against the
private pilot directory and transfers OUTPUT to `Documents/pair.json` in the
iOS app container. There is one five-minute random invitation for each
unenrolled role, `phone` and `watch`. The operator can renew unused invitations
by running the command again. Each role occupies one slot. An existing slot
rejects subsequent enrollment attempts. Five failed attempts lock an
invitation, including attempts with the correct code and invalid signatures.

For a proxy with a system-trusted certificate, set `endpoint` to the HTTPS
origin in `[approvals].external_url` and remove `pin` before transferring the
invitation. Omit `PILOT_TLS_DEFINE` from the build so the app uses the default
App Transport Security policy. Keep the role codes for devices that still
need to enroll.

For an already enrolled device, put `endpoint` and, for a pinned connection,
`pin` in `Documents/pair.json`. Verify the copied file by reading it back
over the paired-device connection. On the Watch, the file selects direct
HTTPS and preserves the enrolled keys.

Each device generates separate P-256 read and approval keys in its Secure
Enclave. On the iPhone the approval key requires the current biometric set. On Watch
both keys require a passcode-protected, unlocked device. For enrollment each
key signs the same message. The hub verifies both signatures and stores only
public keys. The trusted delivery of the invitation establishes the device
identity. This protocol includes no remote hardware attestation.

The app shows both enrolled public-key fingerprints under **Device key
fingerprints**. Compare them with `hub.py devices list` using the same hub
configuration and user account as the service. Each fingerprint is the
first eight bytes of the SHA-256 digest over the SPKI DER, in lowercase hex
with a hyphen every two bytes. Run `hub.py devices revoke phone` or
`hub.py devices revoke watch` to invalidate those keys immediately. These
commands use a private Unix socket while the hub is running and access the
registry directly when it is stopped.

## Signed messages

A message consists of consecutive fields. Each field contains a four-byte
unsigned big-endian length followed by that many ASCII bytes. The first field
is `agent-hub/pilot/v1/` followed by the operation. Public keys use base64 SPKI
DER. Signatures use ECDSA with SHA-256, encoded as base64 DER.

| Operation | Fields following the domain | Key |
|---|---|---|
| `enroll` | role, pairing code, read public key, approval public key | Both |
| `pending` | role, decimal Unix time, 32-character nonce | Read |
| `push-token` | phone, decimal Unix time, 32-character nonce, hexadecimal APNs device token | Phone read |
| `approve` | role, decimal Unix time, nonce, request ID, call digest | Approval |
| `deny` | role, decimal Unix time, nonce, request ID, call digest | Read |

The hub accepts a 60-second clock window and checks nonce reuse during that
window. An accepted decision consumes a pending request before any upstream I/O.
A restarted pilot loses pending requests. The request digest is lowercase hex
SHA-256 over the hub's canonical JSON bytes. The device decodes the base64 call,
hashes those exact bytes, and renders them for review. A receipt records the
device role, decision and correlated upstream outcome in the hub's audit log.

## Wrist test

Enroll the iPhone, then enroll the companion on the paired Watch. Submit a synthetic
send and a trash request through the device-enabled pilot. On the iPhone, **Stage wrist
test** fetches the current pending calls and schedules local notifications 20
seconds later, spaced 35 seconds apart. Lock the iPhone and keep the Watch on-wrist
and unlocked. Use **Review to approve** to inspect the call on the Watch and
tap **Approve**, or use **Deny**. Compare both request IDs with the mailbox and
the device attributed in the audit. This exercises actual device signatures
and notification actions.

## Server-initiated wrist alerts

The development iPhone build requests notification permission and registers
with APNs when the enrolled phone app becomes active. It signs its token update
and posts it over the HTTPS connection. The hub persists it with the phone
enrollment. The Watch signs decisions with its own enrolled keys.

In the private pilot state directory, `apns.json` specifies `team_id`,
`key_id`, `topic` (the iPhone bundle ID), and `signing_key_ref` (a 1Password
reference readable with `op read` that returns the APNs private key as PEM).
The pilot sends only to Apple's sandbox. It uses the system HTTP/2 curl and
caches its ES256 provider token for 45 minutes. New pending requests generate
one alert. A repeated pending call reuses the request and sends no new alert.
The notification contains the agent, tool, request identifier and digest.
The review fetches the canonical call from the hub.

For the hardware test, open the enrolled phone app once and confirm its signed
registration in the hub's audit. Lock the phone and submit a new dummy send
or trash from a pilot client. The `apns` audit entry correlates Apple's
acceptance or failure with the request ID. After a Watch tap, check the
signed decision and read back the mailbox. A provider failure leaves the
request pending and available in the app.

## Tool approvals on the configured hub

An optional `[approvals]` table enables the device listener on the running
hub. It requires `host` (a specific bind IP address), `port`, and
`device_dir` (the private enrollment and APNs configuration directory).
Omit `agents` to derive the set of clients from the tool allowlists, or list
every client with access to a gated tool, including conditional gates.
The optional `key_reader` must be an absolute
path to an executable that accepts `read REFERENCE`, and defaults to
`/usr/local/bin/op`. Restart the hub to change the approval settings.

The listener uses TLS by default and loads `cert.pem` and `tls.key` from
`device_dir`. Behind a TLS-terminating reverse proxy, bind `host` to a loopback
IP and set `tls = false`. Set `external_url` to the proxy's HTTPS origin
(`https://HOST[:PORT]`, with no path, query or fragment). The listener accepts
the `Host` header for that origin, the bind address and standard loopback names.

For example, with `host = "127.0.0.1"` and `port = 19899`, use the following
command to route only `/approvals/` to the device listener. Tailscale Serve
strips the mount path, so the backend URL supplies it again.
[Tailscale Serve reference](https://tailscale.com/docs/reference/tailscale-cli/serve) ·
[Tailscale proxy implementation](https://github.com/tailscale/tailscale/blob/main/ipn/ipnlocal/serve.go#L1233-L1246)

```sh
tailscale serve --bg --set-path=/approvals/ http://127.0.0.1:19899/approvals
```

All requests bind exact tool arguments in the signed review. Fastmail sends,
Fastmail moves to Trash, Logseq block deletions, and Logseq batch property
sets and deletions always require approval. A referenced Fastmail draft is
read for review and checked again before sending. Replies and forwards use
the same review for an original-message reference. Fastmail updates run
directly only with allowlisted fields, Boolean flags, and a verified folder
outside Junk and Trash when moving a message. Trash and update requests accept
up to ten distinct message IDs. The hub reads each subject for the review and
checks the Trash receipt against every approved ID.

Todoist comment batches run directly only when the hub verifies every
target project is private and outside a workspace, and notifications are
limited to `me` or `none`. Approval reviews show the full comment, target,
sharing status and requested notifications. Logseq deletion reviews show the
block or page and its descendant tree. The hub checks the tree again before
dispatching the delete. Logseq block moves run directly.

The APNs alert includes the client, tool and request reference. The device
fetches the review and can approve or deny. The hub logs a partial or
ambiguous dispatch as `unknown` and a failed pre-dispatch recheck as `aborted`.
A deny consumes the request without
dispatch and starts a five-minute cooldown for the requesting client.
Each client can have four of the hub's sixteen pending requests and create
thirty new requests in a rolling hour. The audit log correlates request
IDs, client identity, Watch or phone decisions, and dispatch outcomes.

The hub listener's `/status` and `/status/timeline.json` use the same
`[hub.status]` Basic authentication. Both show pending request metadata
and up to 100 recently created requests from a bounded audit tail, with
device and APNs outcomes and elapsed times where recorded. A restart or
policy reload drops pending requests. Reload cancellations appear as
`expired` in the timeline. Rows without an approval decision event appear as
`incomplete`. Status responses contain no tool arguments,
reviews, or results.

Run only one device listener per enrollment directory. The existing
development APNs topic and pin can be carried from the dummy pilot to the
configured hub using the same listener address and directory. The phone
and Watch retain their previously enrolled keys. The server keeps pending
requests in memory for up to 15 minutes.
