# Latch threat model outline (pre-1.0)

**Superseded by** [`threat-model.md`](threat-model.md) (v1). Kept as a short index for grant packs.

Status: outline → **v1 living doc** — still not a completed audit. For Alpha-Omega / Secure OSS tracks.

## Assets

- Ed25519 seeds / identity files
- Invite tokens (capability: host/port/scopes/expiry)
- Session/task payloads on the wire
- Peer authenticity (`peer_id`)

## Trust boundaries

| Boundary | Today | Gap |
|---|---|---|
| Invite signature | Verified | No revocation list |
| TLS server identity | CN=`peer_id` | Lab clients may disable CA validation |
| Mutual TLS | Not required | Impersonation if only one side authenticated |
| Scopes | Checked on ask path | Not enforced as a full PDP everywhere |
| NAT / relay | Not shipped | Availability & metadata leakage TBD |

## Attacker goals (selected)

1. Forge invites → bind victims to attacker peers  
2. Replay expired invites  
3. Downgrade to cleartext on L0 demos mistaken for production  
4. Cross-lang parser divergence (Python vs Node)

## Mitigations present

- Canonical JSON + signature over exact invite bytes  
- Cross-lang conformance script  
- Docs labeling L0/L1 vs L2 claims  

## Mitigations missing (funding targets)

- Mutual auth defaults, cert pinning helpers  
- Fuzzing framing + invite parsers  
- SBOM + signed releases  
- Formal threat model v1 + disclosure drill  
