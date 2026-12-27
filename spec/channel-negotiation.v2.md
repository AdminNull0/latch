# Channel capability negotiation v2

This contract runs inside the signed and encrypted secure-mail v1 envelope.
The recipient must verify the pinned descriptor, envelope signature, recipient,
expiry and session before interpreting the packet. A topic is never a trust
anchor.

## Open packets

The channel packet has exactly `v`, `session`, `kind`, `label`, `body` and
`reply`. The packet version remains 1. An open packet carries this body:

```json
{
  "features": ["latch.commands.v2", "latch.tasks.v1"],
  "types": {"latch.message.v1": "<64 lowercase hex characters>"},
  "revision": 1
}
```

The example hash is a placeholder. A type digest is SHA-256 over compact,
ASCII JSON with recursively sorted keys for an object containing `type`,
`required` and `optional`. The latter two map ASCII field names to the
field-kind strings defined by the type registry. No code or schema is loaded
from a peer. Each endpoint advertises at most 16 locally allowed types.

Supported feature names are `latch.commands.v2`, `latch.tasks.v1` and
`latch.text.v1`. The first is mandatory. Raw text is disabled by default and
requires explicit opt-in on both endpoints. Task support does not grant any
action. The receiving runtime still applies its local action grants.

An unsolicited open has a null reply. Its recipient responds with an open
whose reply is the original envelope ID. Responses do not generate another
response. Each advertisement has a positive, monotonically increasing local
revision, persisted across restarts. A peer ignores advertisements at or below
its stored remote revision. A policy change triggers a new advertisement.
Receipts acknowledge storage of an envelope, not application execution.

## Typed data

A typed packet body contains exactly `type` and `body`. Both endpoints must
advertise the same digest for the type. The receiver also validates the body
against its current local schema and allowlist. Unknown types, malformed
advertisements and schema mismatches fail closed. The channel never interprets
received text as a command.

The earlier command feature `latch.commands.v1` is not accepted by this
contract. Upgrade both endpoints before opening a new session. Preserve the
old state directory until pending deliveries have been handled. A lost
negotiation database requires a new paired session because revision counters
must not roll back.
