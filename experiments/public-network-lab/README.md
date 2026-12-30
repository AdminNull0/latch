# Accountless public-network transport experiments

## Scope

All runtime probes used Docker Desktop and synthetic data. No host ports were published, no user credentials were used, and no relay or broker was deployed for other peers. Client software may run a local daemon or an ephemeral endpoint as part of its protocol. Public networks still depend on operators, quotas, and Internet connectivity.

These are single-host experiments. Several probes use two clients in one container. Iroh, IPFS, Syncthing and WebRTC used separate Docker networks. No independent Internet access networks or Grokbot were involved in this round. A result does not establish production reliability.

## Observations

Times are seconds per verified transfer, except where noted. Each measurement is a single sample. Setup is excluded unless specified. Methods differ, so the table is not a throughput ranking.

| Candidate | Observed result | Measurement and limitations |
|---|---|---|
| Magic Wormhole | Passed | 1 B 0.420 s, 1 KiB 0.481 s, 16 KiB 0.764 s. PAKE verifier matched; application messages and hash acknowledgements used the public mailbox. Setup 1.317 s. This did not test bulk Transit. |
| ntfy.sh | Passed | 1 B 2.328 s, 1 KiB 1.442 s, 2 KiB 1.429 s. Encrypted publish and cached readback in one client. No independent peer ACK. Public quotas and retention apply. |
| Iroh | Passed | 1 B 0.802 s, 1 KiB 0.774 s, 128 KiB 3.141 s, 1 MiB 22.512 s. Setup 4.420 s. Two isolated Docker networks used the default public relay address. One path was observed, but its type was not established. |
| Tor onion services | Passed | 1 KiB 9.892 s, 128 KiB 2.140 s, 1 MiB 5.130 s. Public Tor circuits, an ephemeral onion endpoint and an authenticated HTTP request. Bootstrap 12.003 s. A single Tor daemon served both roles. |
| SimpleX | Passed with a size limit | 1 B 1.553 s, 1 KiB 2.075 s, 4 KiB 1.540 s, 8 KiB 2.084 s. Two local clients paired through default public relays and exchanged hash replies. A 16 KiB text command was rejected with `largeMsg`. |
| Nostr | Passed on one relay | `nos.lol` returned the signed, encrypted test event in 1.142 s including connection. Custom kind 1337 and NIP-44 encryption were used. This is not a NIP-17 interoperability test. The host security product blocked `relay.damus.io`; it is excluded from future probes. |
| Hyperswarm | Timed out | Public discovery setup reached the connection phase, but no peer connection completed within 90 s. Cause unconfirmed. |
| IPFS / Kubo | Partial | A 1 KiB encrypted object was added and provided to the public DHT. Retrieval timed out within the bounded run. No verified delivery. Kubo also reported a newer release was available. |
| Syncthing | Timed out | Both clients joined public relays, but a 1 KiB file did not synchronize within 120 s. Some relay-pool responses failed to parse. No verified transfer. |
| MQTT / Eclipse test broker | Timed out | TLS-only attempt to `test.mosquitto.org:8886`. The recorded run did not identify the precise stage. The public broker is intended for testing. |
| WebRTC + public STUN + ntfy | Failed before transfer | Both clients reported an HTTP error during signaling. The original run did not record the status. No TURN was used. |
| Cloudflare Quick Tunnel | Failed before transfer | A temporary capability-protected endpoint was attempted inside Docker. The client returned `URLError`. The cause was not established. No host port was exposed. |
| BitTorrent DHT | Historical evidence | The earlier user/Grokbot exchange reported 128 KiB in 36m18s including a timeout and resume. It was not rerun in this lab. |

Raw per-probe observations are in the adjacent `*.jsonl` files. The prior local-only lab is in [../transport-lab](../transport-lab/README.md). Its measurements must not be treated as public-network measurements.

## Other candidates

| Candidate | Eligibility or evidence |
|---|---|
| libp2p | A networking toolkit. The earlier local relay and direct tests passed. No general-purpose public relay for the Latch protocol was verified here. |
| Hypercore | Replication log, typically paired with Hyperswarm for discovery and transport. No separate public transfer was verified. |
| Waku | Public network has discovery and light protocols. RLN sending membership can require on-chain registration and fees. Accountless sending was not verified. |
| Matrix / XMPP | Normal authenticated messaging requires an account on a participating server. Guest capabilities vary and were not verified for durable private messaging. |
| Tailscale / ZeroTier / NetBird | Coordination or network membership requires an operator-managed identity or authorization. No qualifying public network was verified. |
| S3 / R2 | Writing normally requires an account or credentials from an existing owner. A presigned URL requires an authorized issuer. |
| NATS / Redis / RabbitMQ | Require a broker. No suitable public broker was verified. Local brokers are outside the requested scope. |
| QUIC / TCP / UDP | Transport primitives. They do not supply public discovery or NAT relays on their own. |

## Decision

Keep Latch envelopes, permissions, receipts and durable checkpoints independent of transport. Iroh is a promising interactive path, subject to public-relay limits and availability. Magic Wormhole and SimpleX merit further evaluation for small messages. ntfy is a simple fallback with quotas. Tor is a candidate when onion routing matters and setup cost is acceptable. Nostr requires careful relay selection and metadata protection.

The Iroh maintainers recommend against relying on public relays for production workloads. Public services may change limits or disappear. No free public infrastructure provides an unconditional delivery guarantee. [Iroh FAQ](https://docs.iroh.computer/about/faq) and [relay guidance](https://docs.iroh.computer/add-a-relay).

## Security and reproducibility

The host security product blocked `relay.damus.io` during the Nostr attempt. Docker traffic still traverses the host network. The domain was removed from the probe target list. The alert does not establish whether the endpoint was malicious. Do not disable protection or allowlist it to run these tests. All messages were synthetic. Some public networks retain encrypted events or expose metadata.

After the network runs, the temporary Tor and Cloudflare HTTP handlers were hardened with expiring request signatures, replay rejection, a concurrency cap and no HTTP redirects for Cloudflare. Three offline guard tests passed. The public transfer measurements above came from the earlier handlers and were not repeated after this change. The final static audit scanned 205 files with no findings, which does not establish security correctness.

Build images from the repository root with Docker Desktop running. The existing transport lab image supplies Iroh, WebRTC and MQTT dependencies.

```powershell
docker build -f experiments/transport-lab/Dockerfile -t latch-transport-lab:local .
docker build -f experiments/public-network-lab/Dockerfile -t latch-public-probe:local .
docker build -f experiments/public-network-lab/Dockerfile.node -t latch-public-node:local .
docker build -f experiments/public-network-lab/Dockerfile.tor -t latch-public-tor:local .
docker build -f experiments/public-network-lab/Dockerfile.cloudflare -t latch-public-cloudflare:local .
docker build -f experiments/public-network-lab/Dockerfile.simplex -t latch-public-simplex:local .
```

The Compose runners clean up their own project resources. Run only probes appropriate for your network policy. Public services can impose limits, and repeated runs may consume quota.

```powershell
docker run --rm --cap-drop ALL --security-opt no-new-privileges latch-public-probe:local ntfy
docker run --rm --cap-drop ALL --security-opt no-new-privileges latch-public-probe:local wormhole
docker run --rm --cap-drop ALL --security-opt no-new-privileges latch-public-node:local nostr
docker run --rm --cap-drop ALL --security-opt no-new-privileges latch-public-node:local hyperswarm
./experiments/public-network-lab/run-iroh.ps1
./experiments/public-network-lab/run-ipfs.ps1
./experiments/public-network-lab/run-syncthing.ps1
./experiments/public-network-lab/run-webrtc.ps1
```

Tor, Cloudflare and SimpleX use writable temporary storage and no host ports.

```powershell
docker run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,noexec,nosuid,size=128m latch-public-tor:local
docker run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,noexec,nosuid,size=64m latch-public-cloudflare:local
docker run --rm --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:rw,noexec,nosuid,size=256m latch-public-simplex:local 1 1024 4096 8192
```

The MQTT probe is `mqtt_probe.py` and uses the transport lab image with a read-only file mount. See [the Eclipse test broker documentation](https://test.mosquitto.org/), [Magic Wormhole API](https://magic-wormhole.readthedocs.io/en/latest/introduction.html), [SimpleX bot API](https://github.com/simplex-chat/simplex-chat/blob/stable/packages/simplex-chat-client/typescript/README.md), [Syncthing discovery](https://docs.syncthing.net/users/stdiscosrv.html), [IPFS privacy](https://docs.ipfs.tech/concepts/privacy-and-encryption/), [Waku RLN](https://blog.waku.org/2024-07-10-rln-v2-stateless-light-clients/), and [Cloudflare Quick Tunnels](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/).
