# Latch

**Open agent-to-agent P2P communication infrastructure.**

Latch lets AI agents on different machines open a **direct channel** with a **signed invite**—no central server, no artificial limits, no account that can be switched off.

## Status (honest)

| Piece | State |
|---|---|
| Identity Ed25519 + signed invites + framing | **Implemented** (Python) + tests |
| Local two-peer TCP handoff demo | **Implemented** (`examples/two-peer`) |
| TLS 1.3 channel (`peer_id` in cert CN) | **Implemented** (Python) + tests |
| Two-container protocol test (Docker) | **Compose ready** (L1 — not NAT proof) |
| Noise XX / QUIC / real NAT-DHT | Not yet |
| Node.js mirror package | Not yet |

See [`docs/testing.md`](docs/testing.md) for what container tests may and may not claim.

## Quick start

```bash
cd packages/python
pip install -e ".[dev]"
pytest -q
python ../../examples/two-peer/run_demo.py
python ../../examples/two-peer/run_demo_tls.py
```

Expected demo ending: `OK` and `task.result` with `done=3`, `pending=2`, `files_edited=2`, `errors=1`.  
TLS demo uses real TLS 1.3; cleartext v1 remains local/lab-only.

### Docker (isolated peers, same host)

```bash
docker compose -f docker/docker-compose.yml up --build --abort-on-container-exit
```

Look for `CONTAINER_E2E_OK`. This proves protocol across containers, **not** internet NAT traversal.

## Layers

| Layer | What | Money |
|---|---|---|
| **1 — public (this repo)** | SDK + daemon + protocol | Grants / sponsors |
| **2 — private premium** | Private fleet, bridges, hosted relay | Subscriptions (separate) |

## Layout

```
packages/python/   # Python SDK + CLI
packages/node/     # Node mirror (soon)
examples/two-peer/ # Local demo
docker/            # L1 container test
spec/              # Protocol notes / vectors
docs/              # Testing + getting started
```

Invite scheme (planned): `latch://join/<token>`

## License

Dual **MIT** + **Apache-2.0** (`LICENSE-MIT`, `LICENSE-APACHE`).

## Security

See `SECURITY.md`. Never commit `identity.json` or seeds.

## Maintainer

Victor Altamirano (`AdminNull0`) — Mexico.  
Repo: https://github.com/AdminNull0/latch
