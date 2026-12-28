# Chunked Context benchmark

One Docker Desktop run used libtorrent 2.0.11, isolated loopback DHT nodes,
relaxed lab rate limits and no public-network pacing. Times include CLI startup
and bootstrap. They are not public-network performance estimates.

| File | DHT items | Send | Receive | Receipt check |
| --- | ---: | ---: | ---: | ---: |
| 1 KiB | 4 | 1.79 s | 16.70 s | 1.39 s |
| 16 KiB | 27 | 49.30 s | 17.21 s | 1.36 s |
| 64 KiB | 100 | 56.47 s | 19.12 s | 1.37 s |

The 64 KiB sender was interrupted after at least two checkpoint entries, then
retried. Its send time measures the retry only. Two of four storage nodes were
removed before the receive. All files matched and all receipts verified. A
lookup for a nonexistent chunk failed closed. Timings vary with DHT routing.

In a separate public-DHT trial, a 4 KiB publication failed after 216.08 seconds.
One retry took 222.70 seconds and published eight items plus the manifest.
This measured publication only. Public retrieval and a signed receipt remain
unverified for this file. Earlier cross-agent delivery succeeded at 1 KiB.

## Doubling-size ping-pong

`ping_pong_sizes.py` plans up to 50 round trips, starting at one byte and
doubling each time. The receiver echoes the bytes it received. Each direction
uses the real Chunked Context queue, encrypted DHT publication, recovery and
signed receipt verification. A private loopback DHT and relaxed lab rate limits
are used. Sessions stay open across rounds, so timings exclude initial bootstrap.
These measurements do not predict Internet latency or throughput.

The current implementation caps each payload at 65,536 bytes. After the 17th
round trip, the harness checks the actual queue rejection with a 65,537-byte
file and stops before allocating the next requested size of 131,072 bytes.
Fifty doubling steps would reach 512 TiB, which is never allocated or sent.
The limit is a configured implementation limit. It does not establish the
maximum capacity of BitTorrent or the host.

The [recorded JSONL results](ping-pong-sizes.jsonl) contain per-direction send,
receive and receipt timings, DHT item counts, payload hashes and the stop reason.
Run the benchmark in an isolated container with

~~~powershell
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:size=128m --memory 768m --cpus 2 latch-bittorrent:dev python /app/experiments/bittorrent/ping_pong_sizes.py --steps 50 --timeout 1800
~~~

Build `latch-bittorrent:dev` from the current checkout first with
`docker build -f docker/Dockerfile.bittorrent -t latch-bittorrent:dev .`.
