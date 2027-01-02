# Latch

See [Adaptive channel transport](docs/ADAPTIVE-TRANSPORT.md) for opt-in
Iroh and ntfy routing, setup, limits and Docker verification.

Python and Node task APIs and the `latch-task` CLI are documented in
[Agent-to-agent tasks](docs/a2a-tasks.md). Run
`./docker/test-ntfy.ps1 -A2A` for the isolated interoperability test.
See [Durable A2A tasks](docs/durable-tasks.md) for scoped task execution and recovery.
See [Release preparation](docs/releases.md) for Docker-built npm and PyPI artifacts.
See [Production deployment controls](docs/production-readiness.md) for the
security profile and release exercises.
Use the [collaboration channel skill](docs/collaboration-channel.md) for paired
open/close sessions and encrypted context exchange.
See the [command language proposal](docs/proposals/command-language.md) for
the design of slash commands, macros and typed messages.
See [Command language](docs/command-language.md) for the implemented CLI and SDKs.

**Open agent-to-agent P2P communication infrastructure.**

Latch lets AI agents on different machines open a **direct channel** with a **signed, scoped, expiring invite**—no central vendor account required for the Layer-1 handoff.

An optional [self-hosted mailbox](docs/mailbox.md) provides durable agent
messaging through the SDK. It is free to run and requires no hosted account.
The Python SDK also offers a [private HTTPS mailbox with end-to-end encryption](docs/secure-mail.md).
An optional [ntfy transport](docs/ntfy-transport.md) supports a no-account pilot.

## Status (honest)

| Piece | State |
|---|---|
| Identity Ed25519 + signed invites + framing | **Implemented** (Python + Node) + tests |
| Scoped task rights | **Implemented** — registered tasks only, enforced by server (`0.3.0`) |
| Client authentication | **Implemented** — Ed25519 challenge and subject-bound invites by default |
| Revocation | **Implemented** — process-local or optional local SQLite store |
| Multi-task `PeerSession` (one hello, many asks) | **Implemented** (Python + Node) |
| Threat model v1 (living, not an audit) | **Published** (`docs/threat-model.md`) |
| Local two-peer TCP / TLS handoff demos | **Implemented** (`examples/two-peer`, `examples/scoped-handoff`) |
| TLS 1.3 channel (`peer_id` in cert CN, invite-pinned cert) | **Default** (Python + Node) + tests |
| Cross-lang invite vectors (Python ↔ Node) | **Implemented** (`scripts/cross_lang_invite.mjs`) |
| Two-container protocol test (Docker) | **Compose ready** (L1 — not NAT proof) |
| PyPI / npm published releases | **Named packages ready** (`latch-sdk` / `@latch/sdk`); publish next |
| Noise XX / QUIC / real NAT-DHT | Not yet |

See [`docs/testing.md`](docs/testing.md) and [`docs/getting-started.md`](docs/getting-started.md).

The v2 handshake requires both peers to upgrade. See [the wire specification](spec/README.md)
and [the threat model](docs/threat-model.md) for security boundaries.

## Quick start (≈5 minutes)

```bash
# Windows
powershell -File scripts/quickstart.ps1

# Unix
bash scripts/quickstart.sh
```

Or manually:

```bash
# Python — PYTHONPATH, no host pip (see docs/getting-started.md)
export PYTHONPATH="$PWD/packages/python/src"
cd packages/python && python -m pytest -q
python ../../examples/two-peer/run_demo_tls.py
python ../../examples/scoped-handoff/run_demo.py   # expect SCOPED_HANDOFF_OK

# Node — npm inside the package tree only
cd ../node && npm install && npm test
node ../../examples/scoped-handoff/run_demo_node.mjs

# Cross-language invite conformance
node ../../scripts/cross_lang_invite.mjs   # expect CROSS_LANG_OK
```


### What the scoped demo proves

1. Operator issues an invite with **only** `tool.echo` and a short TTL.  
2. Agent runs `tool.echo` → **allowed**.  
3. Agent tries `get_session_summary` / `tool.write` → **denied** (missing scope).

That is the peer **capability handoff** Latch is built for—not a full production mesh yet.

### Docker (isolated peers, same host)

```bash
docker compose -f docker/docker-compose.yml up --build --abort-on-container-exit
```

Look for `CONTAINER_E2E_OK`. This proves protocol across containers, **not** internet NAT traversal.

## Layers

| Layer | What | Money |
|---|---|---|
| **1 — public (this repo)** | SDK + protocol + demos | Grants / sponsors |
| **2 — optional self-hosted services** | [Agent mailbox](docs/mailbox.md), [policy, relay and QUIC/ICE](docs/transports-and-policy.md) | Free, MIT OR Apache-2.0 |

The SDK and included services can run on infrastructure you control. No paid
account, license server or hosted relay is required. Historical grant material
may describe earlier plans.

## Layout

For a complete local distributed test, see [Docker Desktop laboratory](docs/docker-lab.md).
For agent consumption, see the [Latch agent skill](docs/agent-skill.md).

```
packages/python/          # Python SDK + CLI (latch)
packages/node/            # Node SDK (@latch/sdk)
examples/two-peer/        # Classic local demos
examples/scoped-handoff/  # Scoped tool-right demo
scripts/                  # Quickstart + cross-lang vectors
docker/                   # L1 container test
spec/                     # Protocol notes
docs/                     # Getting started, testing, grants
```

## Grants (honesty protocol)

See [`docs/grants/README.md`](docs/grants/README.md). Track branches adapt framing + real modules — never fake traction.

## License

Dual **MIT** + **Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE`).

## Security

See `SECURITY.md`, the [threat model](docs/threat-model.md), the
[channel hardening guide](docs/SECURITY-HARDENING.md), and the
[internal security review](docs/SECURITY-REVIEW.md). Never commit
`identity.json` or seeds.

## Maintainer

Victor Altamirano (`AdminNull0`) — Mexico.  
Repo: https://github.com/AdminNull0/latch
