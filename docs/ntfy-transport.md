# Optional ntfy transport

Latch can send its signed HPKE envelopes through an ntfy server. The public
ntfy.sh service allows anonymous use. The transport is a pilot and has no
durable delivery guarantee. The original HTTPS mailbox remains available.

## Verification

From the repository root with Docker Desktop running, use

```powershell
.\docker\test-ntfy.ps1
```

This runs a real ntfy server in an isolated Docker network namespace without
publishing a host port. The test sends synthetic messages both ways, checks
signatures and decryption, rejects a forged envelope, and checks deduplication.

The public test requires explicit opt-in.

```powershell
.\docker\test-ntfy.ps1 -Public -SkipBuild
```

It publishes two synthetic encrypted envelopes to a random topic on ntfy.sh.
The service can see IP addresses, topic names, timing and message sizes.
Its cache and backups may retain ciphertext. No production keys or messages
are used. Public mode needs outbound Internet access.

Run the local reliability exercise with

```powershell
.\docker\test-ntfy.ps1 -SkipBuild -Reliability
```

It simulates a disconnected client and a lost publish response, retries the
same signed envelope, reopens the recipient journal and verifies a correlated
signed acknowledgement. It also retries the acknowledgement. ntfy assigns a
new event ID to each publish, so deduplication uses the Latch message ID.
The test does not establish behavior under a server crash or prolonged outage.

Run the restart and expiration exercise with

```powershell
.\docker\test-ntfy-outage.ps1 -SkipBuild
```

The test restarts a local ntfy server with a disk cache, checks a signed ACK
and rejects an expired Latch envelope. It then stops ntfy for 25 seconds with
a test cache duration of 20 seconds. After restart, the old events expire.
The sender republishes its retained envelope and the receiver suppresses the
duplicate using its persistent journal. The script removes its temporary
container and volume. It takes approximately one minute.

If the sender did not retain the envelope and the ntfy cache expired, this
transport cannot recover the message. The durable outbox described below retains
the sealed envelope for bounded retries.

## Durable delivery

Run the local Docker exercise with

```powershell
.\docker\test-ntfy.ps1 -SkipBuild -Outbox
```

`NtfyOutbox` stores sealed envelopes in a private SQLite database bound to the
sender identity. Enqueue with `enqueue(transport, topic, envelope, descriptor)`
and call `dispatch_due(transport, descriptor)` periodically. Publishing leaves
the message pending until `acknowledge` verifies a signed, encrypted receipt
from the intended recipient. Retry attempts are bounded and use backoff. Inspect
`status` and use `resume` for an unexpired failed or exhausted message after
investigating the failure. Call `prune` to remove old terminal records. The SDK
does not start a background worker automatically.

On the receiving side, use `read_envelopes` with pinned sender descriptors.
`NtfyReceiptStore.ack_for` returns a previously stored signed receipt for an
identical request. If none exists, decrypt and process the request under the
application's authorization rules, then call `record_processed` and publish
the returned ACK. On a repeated request, publish the cached ACK again. Route ACKs
and application messages separately in the application. Store both databases on
private persistent storage and protect their backups.

This provides retry and receipt recovery within the envelope lifetime while the
sender keeps polling. A crash between an application side effect and recording
its receipt can cause the side effect to run again. Applications requiring
exactly-once effects must make processing idempotent or commit their business
state and deduplication record in one transaction.

## Delivery workers

Run the isolated worker exercise with

```powershell
.\docker\test-ntfy.ps1 -SkipBuild -Worker
```

`NtfySenderWorker` dispatches due messages for its configured topic and
checks signed acknowledgements. `NtfyReceiverWorker` verifies requests,
authorizes them, processes them and publishes signed receipts. Each exposes
`tick()` for application scheduling and `run(stop_event, interval=5)` for
a stoppable polling loop. Inspect `last_stats` and `last_error` when running
the loop. Pin peer descriptors before constructing either worker.

`TransactionalInbox` stores receipts in the same SQLite database as the
application's state. Supply trusted local `authorize(connection, sender, text)`
and `handle(connection, sender, text)` callbacks. Authorization must return
`True` to allow the request and is read-only. The handler may use the supplied
connection for application SQL. The inbox commits the changes and signed receipt
together. A repeated request returns the stored receipt. Transport event IDs are
tracked to avoid republishing an ACK on every poll.

Use the same database file for application tables and the inbox. The callbacks
must not perform external side effects, open other connections for writes, or
commit independently. A crash before commit rolls back the database changes.
A crash after commit can be recovered by replaying the receipt. External APIs,
files and other databases require their own idempotency or transactional
coordination. Workers do not start automatically or install system services.

## Integration

Install the Python SDK with the `secure-mail` extra. Use
`latch.ntfy_transport.NtfyTransport` with a trusted HTTPS origin. Create
separate random topic identifiers for each conversation. Treat them as public
identifiers, never as authentication credentials.

Call `send(topic, identity, sender_descriptor, recipient_descriptor,
recipient_peer_id, text)` to encrypt and publish. Call
`receive(topic, recipient_identity, box_key, trusted_senders, journal)` to
verify and decrypt messages. `trusted_senders` maps previously verified peer IDs
to pinned descriptors. `journal` is an `InboxJournal` stored on a private disk.
See `scripts/ntfy_smoke.py` for a complete example.

The journal claims messages before returning them. A crash after the claim
can lose application processing. Applications that need transactional
processing should integrate their own durable work queue and deduplication.
Use signed application-level acknowledgements and bounded retries when
delivery matters. The ntfy message ID is not proof of delivery.

## Limits

Anyone who knows an anonymous topic can read or publish to it. Latch rejects
unknown senders, invalid signatures, expired envelopes and wrong recipients.
An attacker can still flood the topic or interfere with delivery. The public
service may rate-limit or remove messages. Its default cache is 12 hours.

ntfy limits ordinary messages to 4,096 bytes. The serialized envelope counts
toward this limit, so the supported plaintext is smaller than Latch's normal
4,096-byte maximum. Oversized envelopes are rejected before publishing.
There is no fragmentation or guaranteed delivery after cache expiry.

See the [ntfy API](https://docs.ntfy.sh/subscribe/api/),
[limits](https://docs.ntfy.sh/publish/#limitations) and
[privacy policy](https://docs.ntfy.sh/privacy/).
