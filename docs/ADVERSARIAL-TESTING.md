# Automated adversarial testing

From the repository root on Windows, run `./docker/test-adversarial.ps1`.
The script builds the test image and runs it without external networking,
with a read-only root filesystem, dropped capabilities and an ephemeral
temporary filesystem. Docker needs network access during the image build
to obtain the base image and Python dependencies.

The suite generates fresh identities and exercises real cryptography, SQLite
and a local TLS server. It covers descriptor substitution, malformed and
mutated envelopes, clock boundaries, concurrent replay, conflicting IDs,
invalid Olm packets, signed receipt forgery, nonce races and mailbox
authorization. Existing HTTPS tests also check request replay, path and body
binding, and certificate validation.

CI runs the same container checks. A passing run provides regression
evidence for these cases. It does not replace independent cryptographic
review, fuzzing of native dependencies, or testing on independent networks.

The image also runs generated state-machine sequences, process termination
inside SQLite transactions, Python/Node HPKE interoperability, a bounded
Python line-coverage-guided envelope fuzzer and a bidirectional ratchet soak.
The soak reopens stores, reorders messages, replays envelopes and verifies
signed acknowledgements. The default run uses 200 messages and 2,000 fuzz
iterations. For larger local runs after building the image, use the following
commands.

```sh
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,mode=1777 latch-adversarial:local python scripts/security_fuzz.py --iterations 20000 --seed 9180
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,mode=1777 latch-adversarial:local python scripts/security_soak.py --messages 5000
```

The fuzzer compares verified envelopes after JSON decoding. Different JSON
whitespace can represent the same signed data. Native cryptographic code is
not instrumented by this harness.

## Two-agent probe

The bounded probe exchanges two fixed ping/pong rounds using a signed Olm
offer and verifies signed receipts. It never executes received content.
The responder creates an offer with
`python scripts/ratchet_peer_probe.py --state STATE offer`.
Share only that public offer with the pinned initiator. Start the responder
with `run --role responder --session SESSION --seconds 900`. The initiator
runs `run --role initiator --seconds 900` with the offer JSON on standard
input. Both commands use a separate `ratchet-peer-probe` store by default.
The peers must already be paired on the same Latch topic.

The probe is a bounded test harness. To resume either role, retain the same
state directory and run `run --role ROLE --session SESSION --seconds 900`.
The journal preserves message IDs, retry deadlines and progress. Keep the
probe store private and use a fresh offer if the session has expired.
HTTP 429 and transient failures trigger persistent backoff. Authentication
and TLS errors stop the probe. Public ntfy transport exposes connection
metadata and can be rate limited. Check both final reports for completion
and signed acknowledgements.
