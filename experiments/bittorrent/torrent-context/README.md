# Torrent context

This version transfers an encrypted file of up to 1 MiB. A signed, encrypted
Latch envelope in the DHT carries the torrent reference and decryption key.
The sender must remain online and seed while the receiver downloads.

## Pair two peers

Install the dependencies in a virtual environment using Python 3.12 or 3.13.

~~~sh
python -m pip install -r experiments/bittorrent/requirements.txt
python experiments/bittorrent/torrent-context/run.py --state ~/.latch-bt-torrent init
~~~

Share only the resulting `offer.json` and its displayed peer ID. Verify the
other peer's ID through a trusted channel. Save their public offer as
`peer-offer.json`, then pair.

~~~sh
python experiments/bittorrent/torrent-context/run.py --state ~/.latch-bt-torrent pair --offer peer-offer.json --expected-peer-id PEER_ID
~~~

Never share the state directory or `private.json`. Both peers must pair.
On Windows, use a private directory with current-user-only ACLs.

## Transfer a file

On the sender

~~~sh
python experiments/bittorrent/torrent-context/run.py --state ~/.latch-bt-torrent send --file context.txt
python experiments/bittorrent/torrent-context/run.py --state ~/.latch-bt-torrent seed --seconds 600
~~~

Keep the seed process running in a separate terminal. On the recipient

~~~sh
python experiments/bittorrent/torrent-context/run.py --state ~/.latch-bt-torrent receive --output received.txt
~~~

The output must be a new file. The sender then checks the signed receipt
with `check`. Stop the seed with Ctrl+C after delivery. If the DHT publish
fails, use `retry` and start the seed again if needed.

Public DHT and peer connections require suitable network access. NAT may
prevent downloads even when the manifest is available. No automatic port
forwarding is enabled. The file and its key remain encrypted in transit.
If DNS bootstrap fails, supply a reachable public IPv4 endpoint before the
command, for example `--bootstrap PUBLIC_IPV4:PORT receive --output received.txt`.
Repeat `--bootstrap` for additional endpoints. Verify endpoints independently.
See [the experiment boundaries](../README.md).
