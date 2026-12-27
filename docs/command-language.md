# Latch command language

Both SDKs provide a persistent `Channel` and a `latch-channel` CLI.
Slash commands are a local user interface. Agents exchange validated typed
objects inside encrypted envelopes. The Node `latch-command` CLI also parses,
validates and expands data locally.

Python's `Channel` exposes `send`, `send_message`, `send_context`,
`send_secret_ref`, `request_cancel` and `request_task`. Node's `Channel`
provides `send`, `sendContext`, `sendSecretRef`, `requestCancel` and
`submitTask`. Node's lower-level `CommandClient` publishes once and does not
provide channel negotiation or durable delivery.

## Upgrade a paired channel

Both peers must install the updated SDK. Finish pending deliveries before
using `server off`, which cancels queued deliveries. Restart with
`server on` and check `status` for `latch.commands.v2` and `remote_types`.
The peers compare individual schema digests. Policy changes are advertised
automatically. The old `latch.commands.v1` handshake is incompatible.
Raw text requires `compat on` on both peers and the explicit `send-legacy`
command. Normal `send` always creates a typed message.
See [the wire contract](../spec/channel-negotiation.v2.md).

## Commands

Read a command from stdin. The examples use a POSIX shell.

```sh
printf '%s' '/msg The build passed.' | latch-channel command
printf '%s' '/context parser The parser now rejects duplicate keys.' | latch-channel command
printf '%s' '/status' | latch-channel command
printf '%s' '/help' | latch-channel command
```

| Command | Effect |
|---|---|
| `/msg TEXT` | Send a typed message |
| `/context LABEL TEXT` | Send a named context update |
| `/type TYPE JSON` | Send a registered, locally permitted type |
| `/secret REF` | Send an opaque reference with explicit authorization |
| `/task ACTION JSON` | Submit a durable task with explicit authorization |
| `/result TASK_ID` | Read a local task result |
| `/ack MESSAGE_ID` | Inspect a channel delivery receipt |
| `/inbox` | Read and mark received messages |
| `/open`, `/close` | Open or gracefully close the channel |
| `/server on`, `/server off`, `/server status` | Control the local listener |
| `/label NAME`, `/status`, `/help` | Change the local label or inspect state |
| `/macro NAME` | Expand a local macro using `--parameters FILE` |

Plain input becomes a message. Unknown slash commands fail locally. Use
`/msg /literal` to send slash-prefixed text. Commands received as text are
never executed automatically. A receipt confirms storage, not execution.

## Permissions

Both peers initially allow `latch.message.v1` and `latch.context.v1`.
Manage the local send and receive allowlist with

```sh
latch-channel policy list
latch-channel policy grant type latch.secret_ref.v1
latch-channel policy revoke type latch.secret_ref.v1
latch-channel policy grant action review.python
latch-channel policy revoke action review.python
```

Grant an action on the **receiving** peer to enable its registered handler.
The Python built-in handlers are `tool.echo` and `review.python`. The latter
parses source without executing it. Node includes `tool.echo` and accepts
locally registered synchronous handlers through the SDK constructor. Task requests, results and receipts use the
existing durable task protocol. A sender must explicitly authorize dispatch.

```sh
printf '%s' '/task review.python {"source":"def f(x=[]): return x"}' |
  latch-channel command --allow-task
```

To send a secret reference, grant the type on both peers and pass
`--allow-sensitive`. A reference does not grant access to a secret store.
Raw credentials are not supported by `/secret`. The recipient must authorize
any vault access independently. Avoid placing credentials in text messages.

## Extensions and macros

Import a local configuration with `latch-channel config import --file FILE`.
Inspect it with `latch-channel config show`. Import replaces the local policy.
This example registers a data type and a macro.

```json
{
  "v": 1,
  "types": ["latch.message.v1", "latch.context.v1", "org.example.patch.v1"],
  "actions": ["review.python"],
  "extensions": {
    "org.example.patch.v1": {
      "required": {"diff": "text"},
      "optional": {"label": "label"}
    }
  },
  "macros": {
    "review-parser": {
      "parameters": {"source": "text"},
      "steps": [{
        "command": "task",
        "arguments": {
          "action": "review.python",
          "arguments": {"source": "${source}"}
        }
      }]
    }
  }
}
```

Register and grant the extension on both endpoints. Extensions validate data
only. Artifact references contain a name, SHA-256 and size, and never trigger
file retrieval. Review findings and progress are informational messages.

To request cancellation, grant `latch.cancel.v1` on both peers and grant
`task.cancel` on the receiving peer. Send the request with `--allow-task`.
The receiver records a cancellation for that sender and task ID. If the task
has not started, its result is `failed` with code `conflict`. Completed work
cannot be undone, and running handlers cannot be interrupted. A receipt confirms
the request was stored, not that execution was stopped.

Macros expand whole parameter values into up to eight send or task operations.
They cannot invoke other macros or shell commands. A task or secret-reference
step requires its corresponding authorization flag. A sequence can partially
complete if a later delivery fails.

```sh
printf '%s' '{"source":"x = 1"}' > parameters.json
printf '%s' '/macro review-parser' |
  latch-channel command --parameters parameters.json --allow-task
```

Supported field types are `text`, `label`, `string`, `ref`, `hash`,
`size`, `uuid`, `percent`, `strings`, `integer` and `boolean`.
Text is limited to 2,000 UTF-8 bytes. Encoded envelopes also have a transport
size limit. Unknown fields and types are rejected.
The shared [schema](../spec/command-types.v1.json) and
[test vectors](../spec/command-vectors.v1.json) describe the built-in types.

## Node SDK

```js
import {
  parseCommand, typedMessage, authorizeCommandMessage,
  sealCommandMessage, openChannelPacket, sealChannelControl
} from '@latch/sdk'

const plan = parseCommand('/context parser Tests passed')
const value = authorizeCommandMessage(plan.value, ['latch.context.v1'])
const envelope = await sealCommandMessage(identity, peerDescriptor, peerId, sessionId, 'Node', value)
// Persist the envelope and publish with the existing NtfyTransport.
const packet = await openChannelPacket(received, pinnedPeer, identity, boxKey, sessionId)
```

Use the persistent `Channel` for negotiated sessions. Low-level control helpers
are available for protocol tooling and do not implement the negotiation.
Persist and correlate receipts and deduplicate before application processing.
After verifying and authorizing a cancellation packet, pass its authenticated
sender and task ID to `TaskRuntime.cancelIncoming`. It requires the peer's
`task.cancel` grant.
These helpers do not run a background Node channel listener. Use TaskRuntime
for task execution and `submitCommandTask` with explicit authorization.
The standalone CLI accepts `parse`, `validate` and `expand` with stdin input.

## Docker verification

```powershell
docker build -f docker/Dockerfile.verify -t latch-local-verify:dev .
docker run --rm --network none latch-local-verify:dev python -m pytest -q packages/python/tests/test_commands.py
& ./docker/test-ntfy.ps1 -SkipBuild -Channel
```
