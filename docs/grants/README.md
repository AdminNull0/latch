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
| 5 | BlueDot Impact Seed Grants | Rolling | `grant/bluedot-seed` | Submitted 2026-12-13 |
| 6 | Spiral open-intelligence grants | Rolling | `grant/spiral-ai` | **Pack ready** — waiting on Victor &lt;1 min video |
| 7 | GitHub Secure OSS Fund | Rolling | `grant/github-secure` | Rolling |

Skipped for now (wrong eligibility / framing): Interledger HE-only, Schmidt PhD+NYC, HRF/Btrust/Maelstrom (Bitcoin-only), EIC/NSF (wrong jurisdiction), VC equity (needs company + traction). Spiral **bitcoin** track is out for Latch; only the open-intelligence identity/capability angle is in scope.

## Branch contract

Each `grant/*` branch must include:

1. `docs/grants/<TRACK>.md` — fit, **allowed claims**, **forbidden claims**, deliverables, budget sketch
2. Only **real** code/docs adaptations for that angle
3. Pointer back to `main` as the canonical protocol

`main` stays the neutral public SDK.
