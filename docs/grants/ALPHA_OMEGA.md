# Alpha-Omega (OpenSSF)

- **URL:** https://alpha-omega.dev/grants/how-to-apply/
- **Window:** 2027-01-01 … 2027-01-31 (Month 1 intake; Feb co-design; March decision/disbursement)
- **Indicative SOW target:** **$75,000** (9–12 months; includes external audit — deduplicated if OTF Security Lab `#24833` covers audit)
- **Pack:** `docs/grants/alpha-omega/INTAKE_DRAFT.md` + `CHECKLIST.md`
- **Status:** Pack upgraded & ready — **do not submit before 2027-01-01** (Q4 closed)

## Fit

Fund **security hardening** of Latch as an open-source, server-optional P2P capability handoff layer: mutual-TLS defaults, invite anti-replay/revocation, continuous fuzzing (OSS-Fuzz / ClusterFuzzLite), SLSA/Sigstore signing + SBOMs, OpenSSF Best Practices Badge + Scorecard (`>= 8.0`), independent third-party audit, and disclosure drill.

## Allowed claims today

- Pre-1.0 security policy exists (`SECURITY.md`)
- Threat model v1 published (`docs/threat-model.md`) aligning with SDK `0.2.0`
- TLS 1.3 CN=`peer_id` binding implemented (lab/L1); scopes enforced client + server
- Dual Python (`latch-sdk`) & Node (`@latch/sdk`) packages prepared (`0.2.0`, not yet published to PyPI/npm)
- Known gaps listed honestly (no mutual auth default, lab cert verify off, no anti-replay nonce/revocation, no fuzz corpus yet, no external audit, no L2 NAT proof)

## Deliverables if funded

1. Mutual-TLS & pinning helpers with fail-closed "TLS required" defaults
2. Invite anti-replay (`jti`/nonce) + revocation/denylist with cross-language conformance vectors
3. Continuous fuzz targets (OSS-Fuzz / ClusterFuzzLite) for framing + invite verification
4. SLSA provenance / Sigstore signing + CycloneDX/SPDX SBOMs on PyPI & npm releases + OpenSSF Best Practices Badge & Scorecard target (`>= 8.0`)
5. Independent third-party cryptographic & protocol security audit (deduplicated against OTF Security Lab `#24833` if awarded)
6. Recorded disclosure drill against `SECURITY.md` (GHSA/CVE readiness) + AO monthly public progress reports
