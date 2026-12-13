# Latch × NLnet Restack — answers draft R2 (Victor-owned; paste into https://nlnet.nl/propose/)

Fund: Restack Fund | Deadline: 2027-01-03 12:00 CET | Repo: https://github.com/AdminNull0/latch

## R1. Fund

Restack Fund

## R2. Proposal title

Latch: signed capability invites for direct P2P channels (Python + Node)

## R3. Project website(s) / repositories

https://github.com/AdminNull0/latch
https://github.com/AdminNull0/latch/blob/main/docs/testing.md
https://github.com/AdminNull0/latch/blob/main/SECURITY.md

## R4. Summary

Latch lets two programs on different machines open a direct channel with a signed invite. No central server, no account that can be switched off. Each peer has an Ed25519 identity; invites carry scopes and an expiry. A latch://join/<token> URI is planned for those tokens. The issuer states exactly what the joiner may do.

Today: Python SDK + CLI and Node SDK (@latch/sdk) on the same surface — Ed25519, length-prefixed JSON framing, TLS 1.3 with peer_id in the cert CN, cross-lang invite vectors (CROSS_LANG_OK), Docker L1 (CONTAINER_E2E_OK), CI for Python, Node and cross-lang.

The grant buys four things: threat model v1 + invite hardening; a two-host NAT harness with real L2 STUN/hole-punch numbers and relay fallback docs; cross-lang conformance vectors + CI gate; PyPI/npm with a five-minute install. Dual MIT + Apache-2.0. Public Layer 1. No data collected.

## R5. Amount requested (EUR)

32100

## R6. Budget breakdown

Rate: 600 EUR per working day (6-7 h). 53 days over 6 months, about 5,400 EUR per month. Total ask: 32,100 EUR.

1. Threat model v1 + invite hardening, 15 d, 9,000 EUR. Anti-replay, expiry, scope enforcement. Threat model v1 goes into SECURITY.md and docs/.
2. Two-host NAT harness + relay fallback docs, 20 d, 12,000 EUR. Two real networks (one VPS plus one that is not mine). Measured STUN and hole-punch results written down with the setup (DHT is out of scope unless a minimal discovery path is added later and then measured). Documented fallback for the cases hole punching cannot solve.
3. Cross-lang conformance vectors + CI gate, 10 d, 6,000 EUR. Shared invite and framing vectors run on both sides so Python and Node cannot drift. docs/testing.md and docs/reproducibility.md updated.
4. Packaging + five-minute install, 8 d, 4,800 EUR. PyPI + npm, provenance where available.

Labour: 53 d x 600 EUR = 31,800 EUR.
Expenses: 2 small VPS (one to measure from, one to relay) at 25 EUR/month for 6 months = 300 EUR. No travel, no hardware, no paid services.

Total: 32,100 EUR.

## R7. Comparison with other efforts

libp2p is the obvious one to compare with. It already does transports, NAT traversal and DHT, so if all I needed was connectivity I would just use it. What it does not do is make a signed, scoped, expiring invite the way you join. Its unit is a node that exists with a peer ID. For a short-lived agent-to-agent handoff I would drag the whole host stack along just to get a capability check. Latch does the opposite. The invite is the join primitive. Two implementations of one surface (Python + Node), shared vectors, and docs that say which test tier a result belongs to.

Noise is a handshake framework. I use TLS 1.3 today. Noise or QUIC would be a transport for me, not a model. A handshake does not say what a joiner may do, and it does not give me an invite to hand out. WireGuard and Noise_IK tunnel hosts, which is a different problem.

WebRTC datachannels matter for the same reason NAT matters. They assume browsers and a signalling server, and the threat model is browser shaped. Latch targets native and CLI peers, on a LAN or behind a hostile NAT.

Matrix and XMPP are federated messaging systems that assume servers I would have to run. Latch is server optional. The point is the direct channel, not federation. Scuttlebutt and Nostr are gossip and relay models with a different consistency story.

MCP is the one I get asked about. It is a tool protocol between an agent and the host it already runs on. It does not replace peer identity or a channel between two machines. A2A and the vendor buses assume a central service, which is exactly what I do not want to require.

Why not only contribute upstream? Because what is missing upstream is not a transport. It is an authorization primitive (signed, scoped, expiring invites) plus conformance for short-lived handoffs across two languages. Latch is the place to design and measure that in the open. Whatever ends up solid (the invite format, the scope semantics, the NAT numbers) can be proposed to libp2p or Noise-style work later. Nothing in Latch needs them forked.

## R8. Technical challenges

1. NAT diversity. Hole punching fails against symmetric NAT and CGNAT, and port mappings move on their own. I have no measured success rates yet. The harness has to measure them and report the failures too, not only the nice cases.
2. Identity to certificate binding. peer_id currently rides in the cert CN. The part I still owe: make that binding proven, not asserted. Tie the Ed25519 identity to the cert key, and prove that the peer holding the invite is the peer named in it. Otherwise anyone can borrow a name.
3. Python to Node drift. Two implementations of signing, canonicalization, expiry and framing will drift. Shared vectors plus a CI gate that fails when the two sides disagree.
4. No central chokepoint. Invite distribution and relaying both have to stay optional. A relay must not read plaintext and must not become a hub. The harness should not depend on central infra either.
5. L1 versus L2 honesty. Everything I can show today is a container bridge on one host. Real two-network results are a deliverable of this grant, not an assumption.
6. Invite lifecycle and the release surface. Replay, revocation, scope enforcement and clock skew need explicit semantics. PyPI and npm also open a supply-chain surface (provenance, signed releases, typosquatting), and that has to be handled before a stranger installs anything.

## R9. Ecosystem / engagement

No users outside me and whoever clones the repo. The feedback loop is issues, CI and arguments in the repository.

Dependencies stay boring: Ed25519 crypto, TLS 1.3 from the standard toolchain, and two small VPS that I only use for measurements. Nothing has to run for identities or invites to work, and no user data is collected.

Engagement: public repo, MIT + Apache-2.0 dual, SECURITY.md and the threat model public from the start, conformance vectors published so somebody else can implement the protocol without asking me, issues used for design review before code gets written, one release note per version. The grant should produce infrastructure other people can use without having to trust me. Documented protocol, reproducible measurements, installable packages, honest test tiers.

## R10. Background - why you

Victor Altamirano (AdminNull0), Mexico. Independent developer. My work is protocols and secure transports.

I wrote the Ed25519 identity and the signed, scoped, expiring invites in Python, then mirrored the same surface in a Node SDK (@latch/sdk). Also mine: the local two-peer demo, the TLS 1.3 channel with peer_id in the cert CN, the cross-language invite vectors and the Docker L1 test. CI covers Python, Node and the cross-language path on this repository.

Why this project. The boring half of agent-to-agent communication is how two machines on different networks agree on who they are talking to and what the joiner may do, without inheriting somebody else's server. That is also where these projects fail quietly: scopes that do not really mean anything, and test claims that outrun the evidence.

European dimension. I am applying as an individual based in Mexico. Latch is open-internet infrastructure released under dual open licences, with public vectors and docs so European reviewers and contributors can shape the protocol without depending on a vendor default. I do not yet have a formal Horizon Europe partner organisation named on this proposal; during the grant I will keep issues, threat-model review and measurement methodology open to European contributors and communities. If that is insufficient for Restack eligibility, I am prepared to add a named European collaborator before contracting.

## R11. Other funding

Mozilla Fellowship LOI submitted Dec 2026, Catalyst Exploratory draft in progress. No money for Latch from either one, and nothing else is funding this at the moment. If another award lands I declare it here.

This grant pays only for the public Layer 1: SDKs, protocol, vectors, docs, measurement harness. The private fleet is not part of this proposal.

## R12. Form dropdowns

- Proposal writing AI: answer honestly after your own rewrite.
- Codebase AI: Yes, the codebase contains AI-generated code.

## R13. Contact

- Name: Victor Alonso Altamirano Izquierdo
- Email: admin.null0@proton.me
- Type: Individual
- Country: Mexico
- Phone: *(paste)*
- Security token: *(paste from token-request@nlnet.nl)*
