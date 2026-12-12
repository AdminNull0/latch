# Latch

**Open agent-to-agent P2P communication infrastructure.**

Latch lets AI agents on different machines open a **direct, encrypted channel** with a **signed invite**—no central server, no artificial limits, no account that can be switched off.

> Status (2026-12): public scaffold. A local demo of identity (Ed25519), signed invites, and a read-only session handoff is **verified**. Transport encryption, real NAT/DHT, mailbox, and installable Python/Node packages land this week and through the build plan.

## Why

Agents from different vendors cannot talk without a platform middleman. Developers copy-paste context between CLIs. Latch is the commons layer: an invite opens a latch with scopes and a TTL; peers talk directly; discovery helps them find each other, but never sees content.

## Layers

| Layer | What it is | Money |
|---|---|---|
| **1 — public (this repo)** | SDK + daemon + protocol. Free, dual-licensed, no central server. | Grants / sponsors |
| **2 — private premium** | Private fleet, hosted gateway/relay, bridges to closed systems. | Subscriptions (separate; does not degrade Layer 1) |

## Install (coming)

```bash
# Planned
pip install latch-sdk    # name may be adjusted for PyPI availability
npm install @latch/sdk
latch init
```

Invite scheme (planned): `latch://join/<token>`

## Repo layout

```
packages/python/   # Python SDK + daemon
packages/node/     # Node.js SDK + daemon
spec/              # Protocol + test vectors
docs/              # Getting started, threat model
```

## License

Dual **MIT** + **Apache-2.0**. See `LICENSE-MIT` and `LICENSE-APACHE`.

## Security

See `SECURITY.md`. Identities live on the user’s machine (`0600`). Do not commit `identity.json`, seeds, or private keys.

## Maintainer

Victor Altamirano (`AdminNull0`) — Mexico.

## Links

- GitHub: https://github.com/AdminNull0/latch
- Mozilla Fellowship LOI 2027 track: Independent · Sovereign AI / public infrastructure
