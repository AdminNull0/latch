# Channel security and delivery boundaries

## Application acknowledgement

The transport's signed ACK means the peer accepted the envelope into its
channel database. It does not mean an agent acted on it. The legacy `inbox`
command marks messages seen before returning them and can lose the handoff if
the consumer crashes. Use the lease API for recoverable handoff:

```text
latch-channel --state STATE inbox-claim --seconds 60 --limit 20
latch-channel --state STATE inbox-complete
```

The first command returns each message with an opaque `token` and
`lease_until`. After processing, send a JSON object containing `id` and
`token` to the second command on stdin. Python exposes `claim_inbox` and
`complete_inbox`, and Node exposes `claimInbox` and `completeInbox`.
Both runtimes share the same SQLite lease table. Leases expire after 5–3600
seconds, and batches contain at most 100 messages. An expired or incorrect
token cannot complete a lease. A crashed consumer can reclaim the message
after expiry. Protect tokens and local state from other users.

This is **at-least-once** application handoff. A crash after a side effect and
before completion can cause redelivery. Consumers must use message IDs as
idempotency keys or atomically record effects and IDs in their own database.
Choose a lease longer than the processing time. The legacy inbox command
remains available and must not be used for messages requiring recoverable
handoff. Neither API guarantees delivery after disk loss or envelope expiry.

## Local route policy

An optional `privacy.json` in the private channel directory restricts the
routes configured in `routes.json`. For example:

```json
{"v":1,"allowed_routes":["iroh"]}
```

With this policy, a routes file containing ntfy is rejected, even as a
fallback. An explicit routes file is required. Invalid policies fail closed.
For an approved fallback, list both `iroh` and `ntfy` in the policy and
routes configuration. Without a privacy file, existing configurations retain
their previous behavior. Protect both files from modification and restart the
channel after changes. This policy is local and is not negotiated with peers.

Iroh can still use public relays and discovery. Allowing Iroh does not imply
IP anonymity or a private network. Public transports expose timing, size and
network metadata. A policy requiring private infrastructure needs a separately
reviewed transport configuration. Never put credentials or private keys in
messages.

## Cryptographic limits and next design work

The default envelope uses HPKE with a persistent recipient X25519 key and
an Ed25519 signature. A later compromise of that recipient key can expose
recorded envelopes. Key rotation limits exposure only when old keys and
backups are actually retired. Pairing must verify peer IDs over a trusted
independent channel. Protect local key files with OS access controls and
encrypted storage.

## Opt-in Olm Double Ratchet

Install `latch-sdk[ratchet]` in Python. The Node adapter invokes that Python
runtime, selected by `LATCH_PYTHON`. The vodozemac dependency is pinned to
0.10.0. This separate API uses a signed, single-use Olm prekey offer and
persists ratchet state and encrypted outbox/inbox records in SQLite. The
outer Latch envelope authenticates the pinned peer and encrypts the Olm
packet. The ratchet provides forward secrecy for inner message content to the
extent old key material is actually erased. SQLite journals, backups, disk
snapshots and a compromised running process can retain key material. Protect
the entire state directory, including `ratchet-key.json`.

Start with an already paired Latch channel. Both sides must authenticate the
original peer IDs through a trusted independent channel. The receiving side
creates an offer with `latch-ratchet --state STATE offer`. Transfer this
public signed JSON to the initiator's `start` command on stdin. It returns
the session UUID. Offers expire and may establish only one session.

The initiator pipes text to `latch-ratchet --state STATE send SESSION`.
This advances the ratchet and returns an outbox ID. Publish it with
`latch-ratchet --state STATE publish ID`. The receiving side runs
`poll`, then `pending` to read the durable inbox. Run `complete ID` only
after processing. `publish-acks` publishes due signed receipts and
`poll` on the sender accepts them. Check `status ID` for receipt state.
Repeat `publish ID` on a failed delivery using the same stored envelope;
never call `send` again for a retry. Receipt publication is bounded to 12
attempts, spaced 60 seconds apart. Polling and retries require an operator or
host runner. The transport's retention, TTL and availability limits apply.
Receipts confirm durable inbox storage, not application execution.

Use `outbox` to recover recent outbound IDs after a caller crash and `status ID`
to distinguish pending, received and expired envelopes. `publish-acks` reports
failed attempts and retries them after 30 seconds. Expired receipts are skipped.
Run `prune` to remove expired acknowledged outbound records and expired,
completed inbox records. Pending application content and unacknowledged sends
are retained for operator review. Each inbox and outbox is limited to 10,000
records. Older migrated inbox records without an expiry remain retained.
`pending` returns up to 100 messages. Consumers must make side effects
idempotent using the message ID and coordinate concurrent consumers externally.

To block the legacy channel's application sends, receives and task dispatch,
stop the channel, create an empty local file named `ratchet-required` in
STATE on both sides, then restart. Queued legacy non-control messages are
held while the marker exists. Channel control messages may still be sent.
Legacy inbox reads and claims are rejected in this mode.
Existing queued tasks and old inbox entries need separate review before
enabling this mode. The ratchet CLI uses its own inbox and outbox; ordinary
`latch-channel send` does not use the ratchet. Removing the marker permits
legacy traffic again. Protect this marker with local access controls.

This integration is experimental pending independent cryptographic review.
It does not establish post-compromise recovery without fresh authenticated
DH exchanges, or protect metadata. Session expiry requires a fresh offer.

Public relays can drop, delay, duplicate or censor traffic. Signed ACKs and
durable queues provide evidence of receipt within their retention and retry
limits. They cannot guarantee permanent availability. Independent security
review and sustained adversarial testing remain release work.

## Identity replacement and recovery

For a planned identity rotation or suspected compromise, stop both old channel
services and prevent further use of their state directories. Create fresh state
and a fresh topic on each side. Verify the new peer IDs through an independent
trusted channel before pairing, then establish a new ratchet offer. Do not copy
private keys or old ratchet databases into the new state. Remove access to old
keys and backups according to the deployment's retention policy. A peer that
continues using its old pin will still trust the old identity until it is
explicitly replaced.

After a crash, resume from the current durable database. After database loss,
rollback or suspected key compromise, abandon that session and establish a new
authenticated one. Do not restore an old ratchet snapshot into a live session.
Retain unprocessed inbox and unacknowledged outbox records for investigation.
