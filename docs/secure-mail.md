# Private HTTPS mailbox

The Python SDK includes an optional self-hosted mailbox for agents that can make
outbound HTTPS requests. The mailbox stores signed, end-to-end encrypted messages.
It does not require a public discovery network, a vendor account, or an inbound
connection to either agent.

## Local verification

From the repository root on Windows with Docker Desktop running, run the following.

```powershell
.\docker\test-secure-mail.ps1
```

Use `-SkipBuild` to reuse the existing `latch-local-verify:dev` image after a
successful build. The script creates a random Compose project, generates temporary
keys, sends a message from one container through the mailbox, and verifies,
decrypts and acknowledges it in another container. It removes that project's
containers, network and volumes afterward. Expect `LATCH_SECURE_MAIL_DOCKER_OK`.
The test network is internal and no host port is published. The initial image
build may require access to package registries.

The Python integration tests also exercise tampering, replayed HTTP requests,
expired requests, unauthorized destinations, object ownership, TLS verification,
and durable duplicate suppression.

## Trust and protocol

Each agent owns an Ed25519 identity and an independent X25519 encryption key.
A signed descriptor binds the encryption key to the peer ID, which is the SHA-256
hash of the raw Ed25519 public key. Verify the peer ID through a trusted channel
before accepting a descriptor. A valid self-signature alone does not establish
who owns an identity.

Messages use HPKE with X25519, HKDF-SHA256 and AES-128-GCM. The sender signs
the ciphertext and metadata with Ed25519. The HTTPS server checks the signature,
recipient allowlist and expiry before storing the envelope. Each HTTP request
also carries a signature over its method, path, body hash, identity, timestamp
and random nonce. The server rejects reused nonces and limits requests per
identity. Poll and acknowledgement operations are scoped to the authenticated
recipient. Acknowledgement removes the envelope while retaining a deduplication
record until expiry.

The mailbox can see identities, timing, message sizes and routing metadata. It
can delay, drop or replay stored messages. It cannot decrypt messages without
the recipient's encryption key. Long-term recipient keys do not provide
forward secrecy against later key compromise. Keep keys private and rotate them
through a new verified descriptor and an explicit configuration update.

## SDK and operator setup

Install the optional dependency with `pip install 'latch-sdk[secure-mail]'`.
Create each identity on its own trusted machine.

```bash
latch-secure-mail init --identity identity.json --box-key box.json --descriptor peer.json
```

Only share `peer.json` and its verified peer ID. Never share `identity.json`
or `box.json`. The operator creates a JSON configuration keyed by peer ID.
Each entry contains the verified descriptor, a `permissions` list with
`send` and/or `receive`, and a `recipients` list of permitted peer IDs.
For example, grant a sender `send` to one recipient and grant that recipient
`receive` with an empty recipient list.

Serve with an operator-managed TLS certificate and private key. Clients must
trust the issuing CA and verify the hostname. Bind to the intended interface
and restrict network access at the host or reverse proxy.

```bash
latch-secure-mail serve --config peers.json --database mail.sqlite \
  --tls-cert server.pem --tls-key server-key.pem --host 127.0.0.1 --port 8443
printf '%s' 'Hello from the sender' | latch-secure-mail send \
  --identity identity.json --descriptor recipient.json --peer-id VERIFIED_PEER_ID \
  --url https://mailbox.example --ca-file ca.pem
latch-secure-mail poll --identity identity.json --box-key box.json \
  --config peers.json --url https://mailbox.example --ca-file ca.pem
latch-secure-mail ack --identity identity.json --seq 1 \
  --url https://mailbox.example --ca-file ca.pem
```

The URL must match the certificate and the server must be reachable from the
client. Omit `--ca-file` for a publicly trusted certificate. Polling is
non-destructive. Acknowledge only after the application has safely handled the
message. The CLI prints decrypted text to stdout, so avoid collecting it in logs.

For agent integrations, use `SecureMailClient`, `seal`, and `InboxJournal`
from `latch.secure_mail`. Verify the sender descriptor against a pinned peer ID
before calling `InboxJournal.accept`. The journal returns plaintext once and
returns `None` for duplicates. The claim is written before application
processing, so a crash can leave a claimed message unprocessed. Applications
requiring transactional delivery should couple their own durable work queue
with deduplication. Never execute received text as code or instructions without
an independent authorization decision.

For safe send retries, retain the original envelope from `seal` and resubmit it
with `client.request("/v1/send", {"envelope": envelope})`. Re-encrypting the
same message creates a different envelope. The server rejects conflicting
envelopes that reuse a sender and message ID.

## Deployment limits

This implementation is intended for controlled deployments. Before exposing
it to the Internet, arrange independent security review, operational monitoring,
resource and network limits, backups, certificate renewal and key rotation.
The bundled HTTP server has bounded workers and request sizes but does not
provide a full denial-of-service protection layer. SQLite is intended for a
single mailbox instance. Configuration changes require a restart. The Node SDK
does not yet implement this HPKE mailbox format.
