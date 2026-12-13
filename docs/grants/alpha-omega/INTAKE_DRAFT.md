# Alpha-Omega Grant Inquiry Form — draft answers (paste Jan 1+)

Form: https://docs.google.com/forms/d/e/1FAIpQLSe67DC5VP-a2lr_6dfYX4krX0tifg20VUG5SzZ49J7FsEuk3w/viewform  
As of 2026-12-13 the form fields were **disabled** (Q4 closed; Q1 opens Jan 1 2027). Keep this ready.

## Contact

| Field | Value |
|---|---|
| First name | Victor |
| Last Name | Altamirano |
| Country | Mexico |
| Contact Email | admin.null0@proton.me |
| Organization or Project | Latch (https://github.com/AdminNull0/latch) |
| Open source licensed? | **Yes** (MIT OR Apache-2.0) |

Register email on response: Yes (optional checkbox).

---

## Describe the project's current state *

Latch is a pre-1.0 dual-licensed (MIT OR Apache-2.0) open-source P2P SDK in Python and Node. Peers use Ed25519 identities and join through signed, scoped, expiring invites; messages use length-prefixed JSON framing; TLS 1.3 places peer_id in the certificate CN. We have automated tests, local demos, a same-host Docker L1 protocol check, and cross-language invite vectors that return CROSS_LANG_OK. SECURITY.md points vulnerability reports to admin.null0@proton.me.

The security-relevant surface is the invite/capability path and identity binding. Today that path works in lab and L1 container tests, but several production controls are still missing: mutual TLS defaults, proven identity↔cert binding, fuzzing of framing/handshake, SBOM/SLSA release provenance, and clearer invite replay/revocation semantics. We deliberately do not claim two-network NAT proof or production users. Layer 1 does not send project telemetry by default.

---

## Describe the desired outcomes that you expect the grant to lead to. *

1. A public threat model v1 for Latch invites and peer channels (no unpatched vuln dumps — design-level risks only).  
2. Hardened invite lifecycle: anti-replay notes, scope/expiry enforcement review, clearer failure modes.  
3. Stronger identity↔TLS binding so peer_id in the cert cannot be borrowed casually.  
4. Fuzz targets for framing and handshake with CI gating.  
5. Release hygiene: SBOM, signed/attested releases where practical, secret-scanning and CodeQL hygiene.  
6. A disclosure drill: sample intake → triage → advisory template published as process, not as a live 0-day.

Success means other implementers can rely on documented security expectations and CI fails when Python/Node security-relevant vectors drift. End-users of tools that embed Latch get fewer ways for a forged or replayed invite to impersonate a peer.

---

## Describe how you intend to achieve those outcomes? *

Solo maintainer work under AdminNull0, starting as soon as Month-3 funds land (or earlier on unpaid prep). Rough order:

- Weeks 1–3: threat model v1 + invite lifecycle audit against current code  
- Weeks 4–7: identity↔cert binding hardening + conformance tests  
- Weeks 8–11: fuzz harness for framing/handshake + CI  
- Weeks 12–16: SBOM/attestation path + SECURITY.md process drill + public monthly notes  

No staff hire required for a first Alpha grant; optional unpaid reviewers. Detail and budget get co-designed in Month 2 with Alpha-Omega if we are invited — this intake stays lightweight on purpose.
