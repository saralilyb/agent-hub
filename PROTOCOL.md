# Approval device protocol

The pilot exposes only `POST /approvals/{operation}` on its device TLS listener.
The MCP listener and the dummy mailbox listen on loopback. The phone validates
the TLS origin and the SHA-256 fingerprint of its leaf certificate, supplied
out of band through Xcode's paired-device file transfer. A Watch provisioned
with the same origin and certificate pin uses its own HTTPS session to read
pending requests and submit signed decisions. Watch builds with no local
invitation file can still relay through the paired iPhone app. The phone
never handles Watch private keys.

## Enrollment

For a self-signed pilot certificate, set `PILOT_TLS_DEFINE = PILOT_TLS_HOST=<IPv4 address>`
in the iOS project's private `Local.xcconfig` and rebuild. Use the same address
as the invitation. The iOS and watchOS targets scope their App Transport Security exception
to that address so its URLSession delegate can use the invited certificate as
a trust anchor. The delegate checks the origin, certificate fingerprint and
Apple server-trust result. The transport accepts only HTTPS and refuses redirects.

The operator runs `tests/pilot_pair.py DIRECTORY HOST OUTPUT` against the
private pilot directory and transfers OUTPUT to `Documents/pair.json` in the
iOS app container. There is one five-minute random invitation for each
unenrolled role, `phone` and `watch`. The operator can renew unused invitations
by running the command again. Each role occupies one slot. An existing slot
rejects subsequent enrollment attempts.

For an already enrolled Watch, copy only the `endpoint` and `pin` fields
to `Documents/pair.json` in the Watch app container. Verify the copied file
by reading it back over the paired-device connection. This selects the
Watch's HTTPS transport and preserves its enrolled device keys.

Each device generates separate P-256 read and approval keys in its Secure
Enclave. On the iPhone the approval key requires the current biometric set. On Watch
both keys require a passcode-protected, unlocked device. For enrollment each
key signs the same message. The hub verifies both signatures and stores only
public keys. The trusted delivery of the invitation establishes the device
identity. This protocol includes no remote hardware attestation.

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
and posts it over the pinned connection. The hub persists it with the phone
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

## Fastmail Trash on the configured hub

An optional `[approvals]` table enables the device listener on the running
hub. It requires `host` (the specific IP address used for the existing
invitation), `port`, `device_dir` (the private directory containing the TLS
keypair, enrollment and APNs configuration), and `agents` (the client names
that must have their Fastmail Trash calls approved). An optional `key_reader`
points to an executable that accepts the same `read REFERENCE` arguments
as `op`. Resolve relative paths from the hub configuration file. Restart
the hub to change the approval settings.

For those clients, `fastmail_delete_email` accepts up to ten distinct
message IDs per approval. The hub reads each subject from Fastmail and
includes it with the exact IDs in the signed review. Subject text is
limited to 256 characters. The APNs alert includes the client, tool and
request reference. The device fetches the review over pinned HTTPS.

The Watch can approve or deny. The hub sends the move to Trash immediately
on approval, then checks Fastmail's receipt against every approved ID. A
partial or ambiguous outcome is logged as `unknown` and requires mailbox
verification before another request. A deny consumes the request without
dispatch. The existing audit log correlates request IDs, client identity,
Watch or phone decisions, and dispatch outcomes.

Run only one device listener per enrollment directory. The existing
development APNs topic and pin can be carried from the dummy pilot to the
configured hub using the same listener address and directory. The phone
and Watch retain their previously enrolled keys. The server keeps pending
requests in memory for up to 15 minutes and discards them on a policy reload
or restart.
