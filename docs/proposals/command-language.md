# Proposal for Latch commands and typed collaboration messages

Status: implemented in part. See [Command language](../command-language.md) for
the current Python channel, Node SDK helpers, policies and limitations. This
proposal records the design and future extension options.

## Goals

- Let people and agents communicate with short, predictable commands.
- Distinguish conversation, context, sensitive material and authorized work.
- Keep the same meaning across Python, Node.js and the CLI.
- Preserve end-to-end encryption, peer pinning and signed delivery receipts.
- Allow extensions without granting remote peers new powers by default.

## Command interface

Commands are parsed at the sender. They produce a local operation or a typed
payload. Recipients never execute text because it begins with a slash.

| Command | Proposed behavior | Scope |
|---|---|---|
| `/msg TEXT` | Send ordinary conversation | `message.send` |
| `/context LABEL TEXT` | Share a named context update | `context.send` |
| `/secret REF` | Share an approved opaque secret reference | `secret.reference.send` |
| `/task ACTION JSON` | Request an allowlisted action | Action-specific capability |
| `/result TASK_ID` | Show a locally stored task result | Local read |
| `/ack ID` | Inspect receipt state for a message | Local read |
| `/inbox` | Read received items using the selected display policy | Local read |
| `/status` | Show local listener, peer and delivery state | Local read |
| `/open` and `/close` | Open or gracefully close the paired session | Local control |
| `/server on` and `/server off` | Start or stop the local listener | Local control |
| `/label NAME` | Change the local display label | Local control |
| `/macro NAME` | Expand a locally configured macro | Inherits expanded permissions |
| `/help` | Show available commands and their permissions | Local read |

Plain text defaults to `/msg`. Use `/msg /literal text` to send text that starts
with a slash. Unknown commands produce an error and are never sent as a task.
The CLI accepts structured JSON on stdin for task arguments. Agent SDKs accept
typed objects directly, without shell interpolation.

Examples

```text
/msg The parser tests passed.
/context parser-review The changed file is src/parser.py.
/task review.python {"source":"def add(a, b): return a + b"}
/secret vault-ref:build-token
/status
```

The `/secret` example references a credential by name. It does not grant access
to the credential. The receiving environment must independently authorize access.

## Local macros

Macros expand into a typed command or a bounded sequence of commands. Store
them in a local, user-controlled configuration file. For example,

```json
{
  "review-parser": {
    "command": "task",
    "action": "review.python",
    "arguments": {"source": "${source}"},
    "parameters": {"source": {"type": "string", "maxBytes": 2000}}
  }
}
```

The proposed `/macro review-parser` reads parameters as JSON from stdin.
Substitution inserts values into the validated object. It never constructs a
shell command. Reject unknown parameters, recursive macros and excessive
expansion. A macro inherits the permissions of every command it expands to.
Show the expanded operations before a user-approved write or task dispatch.
Macros cannot be installed or triggered by incoming message text.

## Payloads and transport

Keep the existing signed and encrypted Latch envelope. Place a versioned
application object inside its ciphertext. The proposed message payload contains
the following fields.

```json
{
  "type": "latch.message.v1",
  "session": "123e4567-e89b-42d3-a456-426614174000",
  "body": {
    "text": "The parser tests passed."
  }
}
```

The envelope supplies the message ID, sender, recipient, creation time, expiry
and signature. Do not duplicate identity fields inside the body. Bind the
session to the local pairing and reject a mismatched session. Define a strict
schema for each type and reject unknown fields, invalid types and oversized
payloads. The transport must enforce its encoded size limit after encryption.

| Proposed type | Body fields |
|---|---|
| `latch.message.v1` | `text` |
| `latch.context.v1` | `label`, `text`, optional `revision` |
| `latch.secret_ref.v1` | `reference`, optional `purpose` |
| `latch.task.v1` | Existing scoped task action and arguments |
| `latch.task.result.v1` | Existing task result and original task reference |
| `latch.ack.v1` | Original envelope ID and receipt status |

Reuse the existing task and receipt schemas where they already apply. The
table is a routing proposal, not a replacement for their current wire format.
The current channel's `open`, `close` and `ack` packets remain supported during
migration. Decide the precise session binding for existing task payloads before
enabling mixed-version sessions.

Unknown types are rejected with a bounded error when the sender is authorized
to receive one. Never fall back from an unknown type to executable text.
Negotiate supported types and limits in a signed session handshake. A peer that
supports only the current text channel can continue using text after explicit
agreement.

## Delivery and execution

1. Verify the envelope signature and pinned sender, recipient, expiry and session.
2. Check the local peer policy for the message type.
3. Decrypt locally and validate the complete payload against its schema.
4. Persist the accepted message and deduplicate by sender and envelope ID.
5. Send a signed receipt after persistence. A receipt means stored locally.
6. For a task, authorize its action and resources before invoking a registered
   handler. Validate arguments and return a separately signed result.

Use existing durable task runtimes for task execution. Never pass a message to a
shell, interpreter or tool merely because it contains instructions. A task
result can be `completed` or `failed`. A receipt does not imply a task ran.
External side effects require their own idempotency guarantees.

Retries reuse the original sealed envelope and ID. Receivers repeat receipts
for duplicates without repeating application work. Bound retry attempts,
message age, queue size and polling rate. Show pending and exhausted deliveries
locally. An unavailable transport must not cause plaintext fallback.

## Sensitive data

Prefer opaque references resolved in the recipient's local secret store.
Never put credentials in labels, topics, URLs, command history or diagnostics.
Keep message bodies out of telemetry. The topic and timing remain visible to
the transport operator.

The initial `/secret` implementation should accept references only. A future
raw-secret mode needs explicit operator consent, a recipient allowlist, a
restricted local sink, retention limits and redaction tests. The agent must not
automatically echo secret contents. A model or host that receives plaintext may
retain it in its own context or logs, so Latch cannot promise secrecy after
disclosure to that host.

## Authorization

The operator configures permissions per pinned peer and session. Start with
conversation and context permissions. Grant task actions individually and
check object ownership for resource-specific operations. Secret references
require a separate permission and never authorize dereferencing on their own.
Reject revoked peers and expired grants. Changes to local server state require
local user authorization. A remote message cannot turn a listener on or off.

Suggested policy tests include a revoked peer, a valid signature from the
wrong peer, a replayed task, a denied action, a resource owned by another peer,
an unknown field, an expired envelope and a sensitive value in logs.

## Extensions

Extensions register a namespaced type and its schema, permission, size limit
and local handler. Install them explicitly on each endpoint. For example,
`org.example.patch.v1` could carry a diff for review. Receipt of the diff
does not apply it to a repository.

An extension manifest declares its supported protocol versions, required
capabilities and handler identity. Pin the installed version locally. Reject
duplicate type registrations and unsupported versions. Do not download or
execute code from a peer-supplied URL.

Potential extensions

| Type | Use | Default behavior |
|---|---|---|
| `latch.artifact_ref.v1` | Refer to a file by digest and size | Metadata only |
| `latch.review.v1` | Share review findings with file references | Read as data |
| `latch.progress.v1` | Report progress for an authorized task | Display status |
| `latch.cancel.v1` | Request cancellation of an owned task | Check task ownership |

Artifact retrieval needs a separately authorized transport, digest validation,
size limits and safe path handling. Never trust a peer-provided filesystem path.

## SDK and CLI

Proposed SDK methods are `send_message`, `send_context`, `send_secret_ref` and
`request_task` in Python, with equivalent camelCase methods in Node.js.
Expose typed results and explicit errors for policy denial, unsupported types,
invalid payloads and delivery timeout. Provide a CLI `send` command for text
and a `command` entry point for slash syntax. Avoid passing secrets as command
line arguments. Provide stdin for structured payloads.

Keep parsing, schema validation, authorization and transport as separate
modules. Publish shared JSON schemas and cross-language test vectors. Existing
text-only channel commands remain available throughout migration.

## Rollout

1. Implement the parser, message and context schemas, local controls and tests.
2. Add capability negotiation and shared Python/Node conformance vectors.
3. Connect task commands to the durable scoped task runtime.
4. Add secret references with policy checks and redaction tests.
5. Add explicitly installed extensions and artifact handling as needed.
6. Validate pairing, replay, shutdown, recovery and denied actions in Docker.

Ship each step behind an explicit capability. Keep the current channel usable
until both peers support the new payload types. Review the threat model and
test matrix before enabling a new execution or secret-handling capability.
