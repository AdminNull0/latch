# Segmented Context

This experiment transfers a logical file as consecutive 64 KiB parts using
the paired Chunked Context identity. Each part uses the existing encrypted
immutable DHT chunks and a signed, encrypted manifest. Session-specific slots
bind each manifest and receipt to its index. The final signed receipt includes
the whole-file SHA-256 after the receiver verifies the reconstructed file.

The default logical limit is 8 MiB. Both operators can explicitly set
`--max-bytes` up to 64 MiB. The receiver rejects headers above its own limit.
This is experimental, and public DHT bulk transfer can generate excessive
traffic. Use the isolated Docker test for benchmarks. Network metadata remains
visible to DHT nodes. Availability depends on DHT retention.

## Usage

Use an existing paired Chunked Context state on each peer. Choose a fresh UUID
for each transfer and share it with the other peer. Run the commands with the
same UUID and opposite roles. The worker requires a Unix-like environment.

~~~sh
python experiments/bittorrent/segmented-context/run.py --state STATE --session UUID --bootstrap PUBLIC_IPV4:PORT --timeout 7200 receive --output NEW_FILE
python experiments/bittorrent/segmented-context/run.py --state STATE --session UUID --bootstrap PUBLIC_IPV4:PORT --timeout 7200 send --file SOURCE
~~~

The sender checkpoints encrypted packets and publication progress in
`STATE/segmented/UUID`. The receiver writes a private partial file beside the
output, checkpoints verified parts, and publishes receipts after durable writes.
Run the same command again to resume. The source must remain unchanged. A final
output is linked into place only after the complete hash matches. Checkpoints
and partial files may contain sensitive information. Protect them and remove
them only after both peers confirm completion.

If a process is killed, an `active.lock` may remain. Confirm no worker is
running for that state and session before removing that specific stale lock.
The sender retries the current part, with a bounded number of attempts.
Previously acknowledged parts are not resent. After an acknowledgment timeout,
the current part's DHT items may be republished. DHT nodes can evict data, so
recovery can still fail. Start a new session if envelopes expire.

Publication uses up to four in-flight immutable items. Public sends remain
paced at one new item per 2.5 seconds. Checkpoints retain acknowledged items
for up to 15 minutes. Resuming a partially published part can reuse those
checkpoints. An acknowledgment timeout republishes that part.

## Isolated test

~~~powershell
docker build -f docker/Dockerfile.bittorrent -t latch-bittorrent:dev .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp:size=256m --memory 1g --cpus 2 latch-bittorrent:dev python /app/experiments/bittorrent/segmented_smoke.py
~~~

The test transfers 128, 256, 512 KiB and 1 MiB, including a stop and restart
of both peers at 256 KiB. It verifies the complete digest and reports wall
time, sender peak RSS and application-level republications. It uses private
loopback DHT nodes with relaxed lab rate limits and 20,000 stored items per
node by default. Results do not predict public-network performance.

The recorded [full run](benchmark.jsonl) completed all four sizes. A 1 MiB
transfer took 295.9 seconds, with a sender peak RSS of 56,372 KiB. With
`--storage-items 700 --worker-restarts 2`, the [pressure test](benchmark-700-items.jsonl)
completed 1 MiB in 433.9 seconds. It required one sender restart and three
application-level republications. An earlier run exhausted its retries under
that pressure. Availability is still not guaranteed.

To reproduce the pressure test, append
`--sizes-kib 1024 --storage-items 700 --worker-restarts 2` to the smoke command.
The restart option belongs to the test harness. In normal use, rerun the
failed worker with the same session and arguments after checking its lock.
Only the current unacknowledged part is republished on resume.

Local rejection checks can be run in the same isolated image with

~~~powershell
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp latch-bittorrent:dev python /app/experiments/bittorrent/segmented_validation.py
~~~
