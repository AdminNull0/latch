# Latch — grant tracks (honesty protocol)

**Rule:** one protocol, many *true* angles. No fake users, no invented tech, no contradictory claims across funders.

## Deadline order (actionable, MX-eligible, Layer-1)

| Priority | Program | Deadline | Branch | Status |
|---|---|---|---|---|
| 0 | Mozilla Fellowship LOI | 2026-12-17 23:59 PT | (submitted separately) | Submitted |
| 1 | Research Software Catalyst Exploratory | **2026-12-31** | `grant/catalyst-research` | Submitted |
| 2 | NLnet Restack | **2027-01-03 12:00 CET** | `grant/nlnet-restack` | Submitted (human-written) |
| 3 | Alpha-Omega | **2027-01-01 … 01-31** | `grant/alpha-omega-security` | Next — form opens Jan 1 |
| 4 | OTF Internet Freedom Fund | Rolling | `grant/otf-freedom` | Concept Note submitted 2026-12-13 |
| 5 | BlueDot Impact Seed Grants | Rolling | `grant/bluedot-seed` | **Pack ready** — agent-capability channel angle |
| 6 | GitHub Secure OSS Fund | Rolling | `grant/github-secure` | Rolling |

Skipped for now (wrong eligibility / framing): Interledger HE-only, Schmidt PhD+NYC, HRF/Btrust/Maelstrom (Bitcoin-only), EIC/NSF (wrong jurisdiction), VC equity (needs company + traction). BlueDot **biosecurity** pitches and generic “AI product” pitches without a capability-handoff threat model are also out.

## Branch contract

Each `grant/*` branch must include:

1. `docs/grants/<TRACK>.md` — fit, **allowed claims**, **forbidden claims**, deliverables, budget sketch
2. Only **real** code/docs adaptations for that angle
3. Pointer back to `main` as the canonical protocol

`main` stays the neutral public SDK.
