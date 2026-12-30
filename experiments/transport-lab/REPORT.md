# Transport comparison

## Decision

Keep Latch transport-independent. Continue with Iroh as the first integration candidate and retain libp2p as a serious alternative. The local benchmark supports both. It does not establish which connects more reliably across independent NATs.

Use an application-level durable outbox and signed Latch receipts across all transports. MQTT is a plausible optional fallback where an operator can provide a suitable broker. The hybrid experiment demonstrates a coordinated switch, which still needs crash-safe resumption and authentication before adoption.

## Results

The complete medians and setup times are in [MEASUREMENTS.md](MEASUREMENTS.md). Raw records are in [results](results/).

| Path | 1 MiB | 10 MiB | 100 MiB |
|---|---:|---:|---:|
| Iroh direct | 11.31 ms | 71.89 ms | 751.47 ms |
| Iroh relay | 9.65 ms | 69.63 ms | 731.32 ms |
| libp2p direct | 14.86 ms | 83.13 ms | 516.98 ms |
| libp2p relay, limits disabled | 22.21 ms | 111.65 ms | 827.28 ms |
| WebRTC direct | 96.79 ms | 929.23 ms | 10.024 s |
| WebRTC TURN | 133.10 ms | 1.183 s | 11.753 s |
| MQTT QoS 1 | 159.94 ms | 689.89 ms | 5.700 s |
| Iroh to MQTT | 109.21 ms | 649.29 ms | 5.590 s |

Each cell is the median of three transfers. The timer starts after setup and stops when the sender receives a matching SHA-256 acknowledgement. Setup times are reported separately. The data is deterministic, generated and hashed as it is streamed in 16 KiB chunks.

The Iroh relay ran between two Docker networks with no direct peer route. The libp2p relay test checked the circuit address and deliberately disabled default relay limits for bulk transfer. The TURN test restricted ICE to relay candidates and checked the selected candidate pair. These tests use a single Docker host, with no WAN latency or independent NAT.

## Limits and negative tests

- With libp2p's default relay limits enabled, 1 KiB succeeded and the following 1 MiB transfer failed with a closed stream and missing matching acknowledgement. The installed implementation defaults to 128 KiB and two minutes per relayed connection. The allowance includes protocol traffic. The unlimited relay results above must not be read as public relay capacity.
- The hybrid closed the Iroh connection after a coordinated switch at 512 KiB and verified the final digest over MQTT. An unexpected interruption, durable checkpoint recovery and replay protection remain untested in this benchmark.
- The existing isolated BitTorrent suite passed its BEP 44, torrent, CLI and chunked-context smoke tests, including receipts, duplicate suppression and tamper checks. Its DHT operations are not comparable to a streamed 100 MiB transfer. The historical Internet test of 128 KiB took 36m18s including a timeout and resume.
- The existing Latch runtime laboratory passed direct, relay, QUIC, ICE/STUN, wrong-subject rejection, network cut, relay recovery, certificate rotation, policy outage/recovery and revocation checks on the repeat run. The first run had one unexpected denial among 100 concurrent-load requests. The repeat allowed all 100. The initial denial's cause was not established.
- The Docker kernel impairment helper reported application-level impairment in the runtime lab. Kernel packet-loss behavior remains unverified.
- The final static security scan reported zero findings across 183 files. It cannot establish correctness of authorization or replace independent review.

## Scope

The transfer benchmark does not use Latch signed receipts, persistent journals or end-to-end application encryption. Iroh and libp2p secure their transport connections, while the isolated MQTT broker is anonymous and unencrypted. No production credentials or user data were used. No external agents were contacted and no host ports were published.

The tests compare Python Iroh and aiortc with JavaScript libp2p. Different runtime and buffering implementations influence the results. The local Iroh relay runs in HTTP development mode, and the public relay service was not tested. The benchmark uses libp2p TCP, Noise and Yamux. Its relay test does not cover DCUtR hole punching.

Before selecting a production default, test independent networks, restricted UDP, relay failure, durable recovery, cross-language interoperability and signed Latch envelopes. Record direct versus relayed routes, p50/p95 latency, throughput, memory and success rate across repeated runs.

## Reproduce

Run `./experiments/transport-lab/run.ps1` from the repository root. See [README.md](README.md) for scenarios and the existing runtime lab command. The default run uses three repetitions and payloads up to 100 MiB. The intentionally limited relay test can be reproduced with the Compose files below after building the Node image.

```powershell
$env:SIZES = '1024,1048576'
$env:ROUNDS = '1'
docker compose -p latch-relay-limit-test -f experiments/transport-lab/compose.yml -f experiments/transport-lab/libp2p.compose.yml -f experiments/transport-lab/libp2p-relay.compose.yml -f experiments/transport-lab/libp2p-relay-default.compose.yml up --abort-on-container-exit --exit-code-from sender
docker compose -p latch-relay-limit-test -f experiments/transport-lab/compose.yml -f experiments/transport-lab/libp2p.compose.yml -f experiments/transport-lab/libp2p-relay.compose.yml -f experiments/transport-lab/libp2p-relay-default.compose.yml down -v
```

An exit code of 1 is expected for the limited relay scenario.
