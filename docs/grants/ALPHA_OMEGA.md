# Alpha-Omega (OpenSSF)

- **URL:** https://alpha-omega.dev/grants/how-to-apply/
- **Form:** https://docs.google.com/forms/d/e/1FAIpQLSe67DC5VP-a2lr_6dfYX4krX0tifg20VUG5SzZ49J7FsEuk3w/viewform
- **Window (Q1 2027):** Submit Jan 1–31 · Co-design Feb · Decision Mar
- **Branch:** `grant/alpha-omega-security`
- **Note:** As of 2026-12-13 the Google Form fields were disabled (Q4 closed). Submit on/after Jan 1.

## Fit

Fund **security hardening** of Latch: threat model, invite/token abuse cases, TLS identity binding review, fuzzing framing/handshake, SBOM/SLSA on releases, disclosure process drill.

## Allowed claims today

- Pre-1.0 security policy exists (`SECURITY.md`)
- TLS CN=peer_id binding implemented (lab/L1)
- Known gaps listed honestly (no mutual auth default, lab TLS trust modes, no fuzz corpus yet, no SBOM/attestations yet)

## Forbidden claims

- Production users / measured NAT success
- “Already audited”
- Disclosing unpatched sensitive vulnerabilities in the intake form

## Human-ready pack

See **`docs/grants/alpha-omega/`** (`FACTS.md`, `INTAKE_DRAFT.md`, `SOW_OUTLINE.md`, `CHECKLIST.md`).
