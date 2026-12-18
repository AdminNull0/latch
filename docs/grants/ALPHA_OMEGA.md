# Alpha-Omega (OpenSSF)

- **URL:** https://alpha-omega.dev/grants/how-to-apply/
- **Window:** 2027-01-01 … 2027-01-31
- **Pack:** `docs/grants/alpha-omega/INTAKE_DRAFT.md` + `CHECKLIST.md`
- **Status:** Pack ready — **do not submit before 2027-01-01** (Q4 closed)

## Fit

Fund **security hardening** of Latch: mutual-auth defaults, invite anti-replay, fuzzing framing/handshake, SBOM/SLSA on releases, disclosure drill.

## Allowed claims today

- Pre-1.0 security policy exists (`SECURITY.md`)
- Threat model v1 published (`docs/threat-model.md`) aligning with SDK `0.2.0`
- TLS CN=peer_id binding implemented (lab/L1); scopes enforced client+server
- Known gaps listed honestly (no mutual auth default, lab cert verify off, no fuzz corpus yet)

## Deliverables if funded

Hardened defaults, anti-replay, fuzz targets, release signing + SBOM, disclosure drill — all published; AO monthly public reports.
