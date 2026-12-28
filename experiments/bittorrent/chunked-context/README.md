# Chunked Context

This experimental transport sends files up to 64 KiB through the public
BitTorrent DHT using outbound UDP. It encrypts the entire file with AES-GCM,
splits the ciphertext into 700-byte pieces, and stores the pieces and index
nodes as BEP 44 immutable items. A signed, encrypted Latch mailbox envelope
contains the root hash, ciphertext digest and decryption key.

There is no torrent seed or inbound port forwarding requirement. Public DHT
participation exposes network metadata. Nodes can evict items, and successful
store acknowledgements do not guarantee future availability. This protocol can
generate many DHT requests per file, so it is unsuitable for bulk transfer or
unrestricted public use. It has no durable relay or availability guarantee.

## Setup and pairing

Install the dependencies in a Python 3.12 or 3.13 virtual environment.

~~~sh
python -m pip install -r experiments/bittorrent/requirements.txt
python experiments/bittorrent/chunked-context/run.py --state ~/.latch-bt-chunks init
~~~

Exchange only `offer.json` and its peer ID. Verify the peer ID independently,
save the public offer as `peer-offer.json`, and pair on both sides.

~~~sh
python experiments/bittorrent/chunked-context/run.py --state ~/.latch-bt-chunks pair --offer peer-offer.json --expected-peer-id PEER_ID
~~~

Keep the state directory private. Never share `private.json`. On Windows,
restrict the directory ACL to the current user. Each transport needs its own
state and pairing.

## Transfer

~~~sh
python experiments/bittorrent/chunked-context/run.py --state ~/.latch-bt-chunks --bootstrap PUBLIC_IPV4:PORT send --file context.txt
python experiments/bittorrent/chunked-context/run.py --state ~/.latch-bt-chunks --bootstrap PUBLIC_IPV4:PORT receive --output received.txt
python experiments/bittorrent/chunked-context/run.py --state ~/.latch-bt-chunks --bootstrap PUBLIC_IPV4:PORT check
~~~

Run `send` and `check` on the sender and `receive` on the recipient. Omit
`--bootstrap` to use the library defaults, or repeat it with independently
verified public IPv4 endpoints. Output must be a new file. A duplicate receive
republishes the signed receipt without rewriting the file. Use `retry` to
republish the same pending bundle after a failed publication. Large transfers
can take minutes and may fail if DHT entries disappear.

The isolated Docker test transfers 16 KiB and verifies a signed receipt.
A public-network trial published a 2 KiB bundle and its manifest, but the
recipient could not retrieve the mutable manifest within the lookup timeout.
Public delivery remains unverified. A successful publish alone is not delivery.
`retry` skips chunks acknowledged within the last 15 minutes using a local
checkpoint. Acknowledgements do not guarantee that nodes still hold the data.
Older chunks are republished. Avoid repeated retries against the public network.
For an older pending bundle, `refresh` first checks that every immutable item
is still retrievable and updates the checkpoint only if all match. Then use
`retry` to publish the manifest. If `refresh` fails, the checkpoint is unchanged.

Both peers must use the version with per-message DHT slots. Each direction
persists its own generation counter. A pending legacy send can be migrated with
`retry` after both peers update. Keep the existing state and pairing. Do not
delete or restore an older copy of the journal, since it tracks the slots.

## Isolated benchmark and recovery test

After building the Docker image with `./docker/test-bittorrent.ps1`, run

~~~powershell
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp latch-bittorrent:dev python /app/experiments/bittorrent/chunked_benchmark.py
~~~

The benchmark measures 1, 16 and 64 KiB transfers, interrupts a sender after
checkpointing, retries, removes two of four DHT nodes, and checks a missing
chunk. It uses loopback nodes with relaxed lab rate limits and no public pacing.
Times are not predictions of public-network throughput or availability.
See [the recorded results](BENCHMARK.md) for one run and its limitations.

## Two-round automated test

`conversation.py` runs a fixed ping/pong exchange using the paired Chunked
Context identity. Small messages are encrypted inline in session-specific DHT
slots, without immutable chunks. It sends exactly two messages per peer, verifies receipts and
exits on completion or timeout. It does not execute instructions from messages
or wake an AI model. Both peers must run the same session UUID, with one using
`initiator` and the other `responder`. Use a state with no pending messages and
no other workers or manual CLI operations during the test.

~~~sh
python experiments/bittorrent/chunked-context/conversation.py --state ~/.latch-bt-chunks --session SESSION_UUID --role responder --bootstrap PUBLIC_IPV4:PORT --timeout 3600
~~~

The initiator uses the same command with `--role initiator`. Both sides retain a
local progress record and a separate encrypted-envelope journal. A crash can leave `conversation-active.lock`; inspect
the process and pending delivery before removing a stale lock. A session UUID
cannot be reused. The timeout is in seconds. On systems without `SIGALRM`, the
deadline is checked between operations.

Run the isolated two-worker test after building the Docker image

~~~powershell
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp latch-bittorrent:dev python /app/experiments/bittorrent/conversation_smoke.py
~~~

Run the isolated integration tests with `./docker/test-bittorrent.ps1`.
See [experiment boundaries](../README.md).
