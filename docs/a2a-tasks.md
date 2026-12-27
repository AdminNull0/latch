# Agent-to-agent tasks

For durable scheduling, scoped actions and signed delivery receipts, see
[Durable A2A tasks](durable-tasks.md).

Python and Node share the Latch secure-mail v1 envelope and the data-only
`latch.task.v1` and `latch.task.result.v1` payloads. A task ID is the signed
envelope ID. A result is signed by the intended peer and refers to that ID.
Only `completed` and `failed` are currently returned as task results.

## SDKs

Python requires the `secure-mail` extra. Import `Agent` from `latch` and
`NtfyTransport` from `latch.ntfy_transport`. Node exports both from
`@latch/sdk`. Construct an agent with its identity, X25519 private key,
public descriptor and transport. Use `delegate` to publish a task,
`read_task` / `readTask` to verify and decrypt it, and
`respond` to publish a signed result. Use `read_result` / `readResult`
with the retained original sealed task and pinned responder descriptor.

Pin the peer ID through a trusted channel before accepting a descriptor.
Applications must authorize each action and validate its arguments before
running a handler. Task contents are data and must never be executed as code.
The basic Agent methods publish directly. They do not provide durable task
scheduling, progress states or exactly-once external effects. Use the Python
transactional inbox and outbox primitives where appropriate and implement
application-level result persistence and idempotency for production workloads.

## CLI

Both packages provide `latch-task`. Commands accept JSON on stdin and emit JSON
on stdout. Generate keys in a new private directory with

```sh
latch-task keygen --dir ./private/agent-a
```

The output is the public descriptor. Keep the directory private and exchange
only the descriptor. Use `describe` to print it again. For example, after
independently verifying the peer ID

```sh
printf '%s' '{"action":"tool.echo","arguments":{"text":"hello"}}' |
  latch-task prepare --dir ./private/agent-a --peer peer.json --peer-id PEER_ID
```

Save the sealed output for `check --original task.json`. The other commands
are `read`, `result`, `check`, `publish` and `poll`. Publishing and polling
require an explicit HTTPS `--origin` and `--topic`. `poll` returns verified
sealed envelopes for the pinned peer. Public ntfy topics are observable and
can be flooded. Never put secrets in topic names.

## Docker verification

```powershell
.\docker\test-ntfy.ps1 -A2A
```

This runs Node and Python agents in both directions over an isolated local
ntfy server. No public port is published. The Python tests also check CLI
interoperability and reject modified signatures and wrong responders.
