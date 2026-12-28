# BitTorrent experiment

This isolated prototype explores BEP 44 mutable DHT items and BitTorrent
payload transfer using Latch secure-mail envelopes. It is an experiment and
is not connected to the production channel runtime.

## Runnable versions

- [DHT mailbox](dht-mailbox/README.md) exchanges small encrypted messages and signed receipts.
- [Torrent context](torrent-context/README.md) transfers encrypted files up to 1 MiB using a DHT manifest and a live seed.
- [Chunked context](chunked-context/README.md) transfers encrypted files up to 64 KiB through immutable DHT items without a torrent seed.

Each version has its own private state directory and requires an explicit,
independently verified peer pairing. These are manual experimental CLIs.

Both CLIs accept repeatable `--bootstrap PUBLIC_IPV4:PORT` before the command.
This disables hostname bootstrap and adds the specified numeric endpoints.
Use trusted, currently reachable endpoints; bootstrap nodes are not identity
authorities. Up to eight endpoints are accepted. Private, loopback, multicast
and special-use addresses are rejected. The isolated test flag is separate.

## Run in Docker Desktop

From the repository root in PowerShell

```powershell
& ./docker/test-bittorrent.ps1
```

The script builds a dedicated image and runs the smoke tests with no external
network, no published ports, a read-only filesystem and a temporary working
directory. Use `-SkipBuild` to reuse the image.

## What the tests cover

- Four real libtorrent sessions form a loopback DHT. One publishes an encrypted
  Latch envelope and another retrieves it through BEP 44.
- The receiver checks the DHT signature and sequence, then verifies and decrypts
  the Latch envelope. A signed encrypted receipt travels in the reverse direction.
- The smoke test rejects a repeated sequence and a modified envelope.
- A second test publishes an encrypted manifest through the DHT, discovers the
  seed through a DHT peer lookup and downloads a 128 KiB context using a real
  torrent. It checks the metadata, ciphertext hash and authenticated decryption.
- The content key is included only inside the encrypted Latch envelope.
- A separate process-based test pairs both CLI versions, transfers data, checks
  signed receipts and verifies duplicate suppression.

The loopback test uses explicit local bootstrap addresses and relaxes DHT
address restrictions for that private network. Those settings are unsuitable
for a public deployment. The test generates temporary identities and keys.

## Boundaries

BEP 44 values should fit within 1,000 bencoded bytes. Each mutable key holds
one current value. A production mailbox would need durable local queues,
sequence tracking across restarts, a signed history or another way to recover
missed messages, acknowledgements, bounded retries and periodic republication.
Nodes may evict entries, and the DHT does not guarantee delivery.

Public DHT participation exposes network metadata such as IP addresses and
lookup activity. Torrent infohashes and public DHT keys are observable.
Encryption protects the payload, subject to correct key handling.

The tests do not establish public DHT reachability, NAT traversal, delivery
after long offline periods, or compatibility with Grokbot's HTTPS-only
environment. They do not provide a production transport, a Node integration,
or automatic agent wake-up. A seed or another holder must remain reachable
for torrent data to be available. A public deployment needs separate network,
resource-exhaustion, abuse and recovery testing.

See the [BEP 44 specification](https://www.bittorrent.org/beps/bep_0044.html)
and [BEP 5](https://www.bittorrent.org/beps/bep_0005.html).
