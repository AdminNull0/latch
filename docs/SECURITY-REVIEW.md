# Internal security review

## Scope and threat model

The review covers the Python and Node channel implementations, adaptive routes,
signed HPKE envelopes, the opt-in Olm adapter, inbox handoff, TLS helpers,
mailbox authorization, and dependency checks. Assume hostile public relays,
untrusted topic traffic, network interruption, duplicate delivery and process
crashes. A pinned peer can still send malicious content. Local administrators,
compromised processes, disk snapshots and stolen private keys are outside the
confidentiality boundary.

## Corrections and verification

| Area | Result |
| --- | --- |
| Application handoff | Expiring leases permit recovery after a consumer crash. Consumers must make side effects idempotent. The legacy `inbox` API remains lossy. |
| Ratchet | Signed single-use prekey offers, encrypted persistent session state, authenticated context binding and durable queues. Invalid Olm packets do not advance stored state. The required-mode marker blocks legacy application traffic and inbox reads while allowing session controls. |
| Receipt recovery | Expired receipts no longer block later receipts. Outbound IDs can be recovered after a caller crash. Completed, expired records can be pruned without deleting pending application content. |
| Transport policy | Explicit local allowlists reject unauthorized routes and custom transport injection when a policy is present. A dangling policy file fails closed. A transport acceptance is never a signed peer receipt. |
| TLS | TLS verification bypass flags are rejected. Pinned certificate identity and fingerprint checks are covered by positive and negative tests. |
| Hostile input | Bounded message sizes, strict envelope verification, rejection of deeply nested JSON, bounded ratchet queues and private state file checks. |
| Authorization | Mailbox requests verify signatures, timestamps and nonces; send permissions and recipient allowlists are checked. Poll and ACK operations are scoped to the authenticated recipient. Task execution requires locally granted scopes and resource ownership checks. |
| Dependencies | Python and Node advisory checks are included in CI. The local editable SDK is skipped by the Python advisory service. Native transitive dependencies require separate review. |

## Reproduce

Build `docker/Dockerfile.verify`, then run the resulting image with
`--network none` for `docker/verify.sh`. The verification image includes a
local ntfy binary for the ratchet transport test. Tests requiring additional
network or opt-in environment flags are skipped in the default run. The CI
workflow separately exercises isolated ICE networking and container images.

Run `sh docker/security-audit.sh` in the image with outbound access for the
Python advisory check. Run `npm audit --omit=dev --audit-level=low` in
`packages/node` for Node. These checks query current advisory databases and
can change over time. The static scanner cannot establish authorization or
cryptographic correctness by itself.

## Verification record

The Docker Desktop verification run passed 117 Python tests and 27 Node tests.
Seven Python tests were opt-in. The isolated transport smoke run passed 24
tests, including real loopback ntfy and Iroh delivery. The separate Docker
internal-network ICE test and public Iroh Python/Node discovery test passed.
The public test used temporary identities in one Docker host and does not
establish reachability across independent networks.
The release archive path filter was tested separately. The static audit reported
zero findings across 230 files, and the Python and Node dependency checks
reported no known vulnerabilities in the assessed environments. Python's
local SDK is excluded from advisory lookup. Test-only fork deprecation warnings
and Node's experimental SQLite warning remain visible.
The ratchet tests include 128 seeded malformed, signed Olm packets and check
that a subsequent valid message still decrypts.

## Remaining release gates

- Obtain an independent review of the Olm integration, offer authentication,
  session lifecycle, replay handling and state rollback, plus both runtimes.
- Exercise the intended deployment on independent networks with extended
  fault injection and record the exact configurations and results.
- Establish OS key protection, disk encryption, backup and restore procedures,
  key rotation and incident response for each deployment. Restoring old ratchet
  state can undermine security. Start a fresh authenticated session after
  state loss or rollback.
- Maintain a dependency inventory and review native Rust and OpenSSL advisories
  and build provenance. Package advisory scans do not audit all embedded code.
- Review the legacy mailbox separately. Its server stores message bodies and
  it does not provide the ratchet's end-to-end confidentiality. Do not use it
  for secrets requiring protection from the mailbox operator.

## Limits

The ratchet is opt-in and experimental. The ordinary HPKE envelope alone does
not provide forward secrecy against later recipient-key compromise. Public
transports expose metadata and can censor or discard messages. Retry budgets,
expiry, skipped-key limits, disk failure and unavailable routes can prevent
delivery. ACKs prove durable peer storage, not application execution. There
is no guarantee of zero loss, exactly-once effects or immunity from attack.
