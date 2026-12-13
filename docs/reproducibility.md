# Reproducibility (research / Catalyst angle)

Latch treats agent-to-agent handoffs as **checkable claims**, not vibes.

## One-command checks (local)

```bash
# Python
cd packages/python && pip install -e ".[dev]" && pytest -q
python ../../examples/two-peer/run_demo.py
python ../../examples/two-peer/run_demo_tls.py

# Node
cd packages/node && npm install && npm test
node ../../examples/two-peer/run_demo_node.mjs
node ../../examples/two-peer/run_demo_node_tls.mjs

# Cross-language invite vectors
node scripts/cross_lang_invite.mjs   # expect CROSS_LANG_OK
```

## What these prove

| Artifact | Claim |
|---|---|
| Invite signature verify | Capability tokens are authentic and scoped |
| `CROSS_LANG_OK` | Python and Node agree on the same invite bytes |
| TLS demo `CN=peer_id` | Transport identity binds to invite peer id (L0/L1) |
| Docker L1 | Protocol works across isolated containers (not NAT proof) |

## What they do **not** prove

- Two-network NAT / DHT success rates
- External production users
- That AI-generated agent code is correct — Latch only verifies the **channel and invite**, not the agent's internal reasoning

## Why this matters for AI-assisted research software

When agents exchange “I finished X / edited Y”, the receiver needs a **machine-checkable** path. Signed invites + cross-language conformance reduce circular trust (“the agent said so”). That is the Catalyst-relevant output: reusable verification scaffolding others can run under open licenses (MIT OR Apache-2.0).
