# Latch

**Open agent-to-agent P2P communication infrastructure.**

Latch lets AI agents on different machines open a **direct channel** with a **signed, scoped, expiring invite**—no central vendor account required for the Layer-1 handoff.

## Status (honest)

| Piece | State |
|---|---|
| Identity Ed25519 + signed invites + framing | **Implemented** (Python + Node) + tests |
| Scoped task rights (`tool.*` / `session.read`) | **Implemented** — enforced client + server (`0.2.0`) |
| Multi-task `PeerSession` (one hello, many asks) | **Implemented** (Python + Node) |
| Threat model v1 (living, not an audit) | **Published** (`docs/threat-model.md`) |
| Local two-peer TCP / TLS handoff demos | **Implemented** (`examples/two-peer`, `examples/scoped-handoff`) |
| TLS 1.3 channel (`peer_id` in cert CN, invite-pinned cert) | **Implemented** (Python + Node) + tests |
| Cross-lang invite vectors (Python ↔ Node) | **Implemented** (`scripts/cross_lang_invite.mjs`) |
| Two-container protocol test (Docker) | **Compose ready** (L1 — not NAT proof) |
| PyPI / npm published releases | **Named packages ready** (`latch-sdk` / `@latch/sdk`); publish next |
| Noise XX / QUIC / real NAT-DHT | Not yet |

See [`docs/testing.md`](docs/testing.md) and [`docs/getting-started.md`](docs/getting-started.md).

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
| **2 — private premium** | Private fleet, bridges, hosted relay | Subscriptions (separate) |

## Layout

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

See `SECURITY.md`. Never commit `identity.json` or seeds.

## Maintainer

Victor Altamirano (`AdminNull0`) — Mexico.  
Repo: https://github.com/AdminNull0/latch
