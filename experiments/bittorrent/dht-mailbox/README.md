# DHT mailbox

This version sends one small encrypted message at a time through a signed
BEP 44 mutable item. The receipt uses a separate signed DHT slot. The actual
message size is constrained by the 1,000-byte bencoded DHT value limit,
including the Latch envelope.

## Pair two peers

From the repository root, install the dependencies in a virtual environment
using Python 3.12 or 3.13.

~~~sh
python -m pip install -r experiments/bittorrent/requirements.txt
python experiments/bittorrent/dht-mailbox/run.py --state ~/.latch-bt-dht init
~~~

Share only the resulting `offer.json` and its displayed peer ID. Verify the
other peer's ID through a trusted channel. Save their public offer as
`peer-offer.json`, then pair.

~~~sh
python experiments/bittorrent/dht-mailbox/run.py --state ~/.latch-bt-dht pair --offer peer-offer.json --expected-peer-id PEER_ID
~~~

Never share the state directory or `private.json`. Both peers must pair.
On Windows, use a private directory with current-user-only ACLs.

## Exchange a message

~~~sh
printf '%s' 'Hello from the DHT test' | python experiments/bittorrent/dht-mailbox/run.py --state ~/.latch-bt-dht send
python experiments/bittorrent/dht-mailbox/run.py --state ~/.latch-bt-dht receive
python experiments/bittorrent/dht-mailbox/run.py --state ~/.latch-bt-dht check
~~~

Run `send` on the sender, `receive` on the recipient and `check` on the sender.
Use `status` to inspect local state. If publication times out, use `retry`
to republish the same pending envelope. A sender cannot replace a pending
message until its signed receipt is verified. Repeating `receive` republishes
the receipt for a duplicate.

Public DHT access requires UDP connectivity and may fail behind NAT or in
restricted agent environments. No automatic port forwarding is enabled.
If DNS bootstrap fails, pass a reachable public IPv4 endpoint before the command.

~~~sh
python experiments/bittorrent/dht-mailbox/run.py --state ~/.latch-bt-dht --bootstrap PUBLIC_IPV4:PORT receive
~~~

Repeat `--bootstrap` for additional endpoints. This bypasses hostname bootstrap
only for that invocation. Verify the endpoint independently before using it.
Publishing and lookup may take up to 90 seconds per operation. This is a
manual experiment, with no delivery guarantee while peers are offline.
See [the experiment boundaries](../README.md).
