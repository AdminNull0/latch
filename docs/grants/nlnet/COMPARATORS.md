# Related efforts — research list (you write the comparison)

Not exhaustive. Check current status yourself before citing.

## Peer / transport stacks

- **libp2p** — modular P2P (IPFS ecosystem); heavy surface; not invite-scoped agent handoffs by default  
- **Noise Protocol Framework** — handshake patterns; Latch TLS path today, Noise optional later  
- **WireGuard / Noise_IK style tunnels** — host VPN, not agent capability invites  
- **WebRTC datachannels** — browser NAT traversal; different threat model and stack  
- **Tor / onion services** — censorship resistance; higher latency; different UX  

## Messaging / collab

- **Matrix / XMPP** — federated messaging; server-centric by default  
- **Secure Scuttlebutt / Nostr** — gossip / relays; different consistency model  

## Agent tooling (adjacent, not replacements)

- **MCP** — tool protocol to a host; does not replace peer identity + direct channel  
- **A2A / vendor agent buses** — often centralised; Latch Layer 1 is server-optional  

## What Latch claims as different (only if true)

- Signed **capability invites** (scopes + expiry) as the join primitive  
- Dual-language **conformance** (Python ↔ Node) from day one  
- Explicit L0/L1/L2 testing honesty in docs  
- Dual MIT/Apache commons Layer 1  

Write your own “what’s new / why not only contribute upstream” paragraph — NLnet cares about this.
