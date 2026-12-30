# Docker transport laboratory

This experiment compares real transport implementations on one Docker Desktop host. It does not change the Latch SDK or contact Grokbot. All benchmark traffic stays on internal Docker networks and no host ports are published. Public images and dependencies are downloaded during builds.

## Run

From the repository root with Docker Desktop running

```powershell
./experiments/transport-lab/run.ps1
```

To run a smaller selection

```powershell
./experiments/transport-lab/run.ps1 -Modes @('iroh','libp2p','webrtc','mqtt','hybrid') -Sizes '1,1024,131072,1048576' -Rounds 3
```

The script creates uniquely named Compose projects, writes JSONL results and removes the temporary containers, networks and volumes after each run. Existing environment values are restored. A failed mode causes the script to report failure.

## Scenarios

| Mode | Implementation |
|---|---|
| iroh | Iroh Python, direct address, no relay |
| iroh-relay | Official Iroh relay between two separate internal networks |
| libp2p | JavaScript TCP, Noise and Yamux |
| libp2p-relay | Circuit Relay v2 between peers, default relay limits disabled for the bulk test |
| webrtc | aiortc ordered data channel, host ICE candidates |
| webrtc-turn | aiortc and coturn, relay-only ICE candidates and selected-pair check |
| mqtt | Mosquitto, QoS 1 with bounded publish batches |
| hybrid | Iroh followed by MQTT after a coordinated primary closure at 512 KiB |

Each payload is generated deterministically and streamed in 16 KiB chunks. The receiver computes SHA-256 and returns it to the sender. Timings include the application hash and acknowledgement. Connection setup is measured separately. The hybrid changes paths during the first sufficiently large transfer and keeps using the fallback afterward.

The benchmark uses synthetic data, temporary identities and an isolated anonymous MQTT broker. Its checksum acknowledgements are not signed Latch receipts. The hybrid switch is coordinated and does not demonstrate recovery from an unexpected crash or durable checkpointing. Iroh relay development mode uses plain HTTP only inside the isolated networks.

## Interpretation

These results describe one host and short runs. Direct paths have no independent NAT or Internet latency. The Iroh relay scenario has no direct route between the peer networks. The libp2p relay is explicitly selected. The TURN scenario verifies the selected ICE pair. Results depend on language implementations, buffer settings, host load and MQTT QoS. They cannot establish public relay capacity or production readiness.

See [REPORT.md](REPORT.md) for measured results and limitations. The existing BitTorrent smoke tests can be run separately using the repository's `docker/Dockerfile.bittorrent`. The existing Latch runtime lab is available through `docker/run-lab.ps1`.
