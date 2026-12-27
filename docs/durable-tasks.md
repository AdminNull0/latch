# Durable A2A tasks

The Python `TaskRuntime` provides a SQLite-backed task queue over ntfy.
Each peer has its own private store and pinned descriptors. The runtime retries
requests until it verifies a result, and retries results until it verifies a
signed receipt. A lost receipt can be recovered when the result is retransmitted.
Retries are bounded by the attempt limit and the original envelope expiry.
Inspect `TaskStore.deliveries()` and explicitly `resume` an exhausted,
unexpired delivery after investigating the failure.

## Configure a worker

Use the same identity and X25519 key as `latch-task keygen`. Load the peer
descriptor from a trusted channel and verify it against the independently
obtained peer ID. The following example assumes these objects are already
loaded as `identity`, `box_key`, `peer_descriptor` and `peer_id`.

```python
from latch.ntfy_transport import NtfyTransport
from latch.review import review_python
from latch.task_runtime import TaskRuntime, TaskStore

store = TaskStore("/private/agent/tasks.sqlite", identity.peer_id)
runtime = TaskRuntime(
    store, NtfyTransport("https://ntfy.sh"), "your-random-topic",
    identity, box_key, {peer_id: peer_descriptor},
    grants={peer_id: {"review.python"}},
    handlers={"review.python": review_python},
)
stats = runtime.tick()
```

Run `runtime.run(stop_event, interval=5)` with a `threading.Event` for
continuous polling. The peer may only invoke actions explicitly granted to it.
Unknown actions are rejected without disclosing a result. Grant only actions
whose local handlers are appropriate for that peer. The sample review handler
inspects Python syntax without executing the source and reports a small set of
findings. It is not a comprehensive security analyzer.

On the requester, use `runtime.submit(peer_id, "review.python",
{"source": "def f(items=[]):\\n    return items\\n"})` and retain the task ID.
Call `runtime.tick()` or run the worker to deliver and collect the result.
Read the persisted result with `store.status(task_id, identity, box_key)`.
Both CLIs can read it with

```sh
latch-task status --dir /private/agent --store /private/agent/tasks.sqlite --task-id TASK_ID
```

Node exports `readTaskStatus` and `prepareResultReceipt` for interoperability.
The durable scheduler currently runs in Python. Node's basic `Agent` does not
provide a durable scheduler. A Node requester must persist its original task,
verified result and receipt before publishing the receipt, and replay the same
receipt when the result is retransmitted.

## Transaction and storage boundaries

Handlers are trusted local functions receiving a SQLite connection and validated
task arguments. Their writes to the same database commit with the stored result.
An interruption before commit rolls back those writes. A repeated request after
commit does not rerun the handler. Return a JSON value or raise
`TaskFailure("invalid_arguments")`, `TaskFailure("not_found")` or
`TaskFailure("conflict")` for an expected failure. Unexpected exceptions roll
back and are retried when the request is polled again.

The SQL authorizer blocks transaction control and access to reserved `latch_`
tables from handlers. Handlers must not perform external side effects or write
through other connections. External effects require their own idempotency
strategy. A failure after an external effect can cause that effect to repeat.

Sealed messages and routing metadata are stored in SQLite. Requester results
are encrypted at rest using a key derived from the local X25519 key. Protect
the database, keys and backups with filesystem permissions. Losing the key
also loses access to stored results. `store.prune(retention=604800)` removes
records after expiry and the retention period. Public ntfy topics expose
traffic metadata and can be flooded or made unavailable.

## Docker verification

```powershell
.\docker\test-ntfy.ps1 -Tasks
```

The test uses a real local ntfy server and a stoppable loopback TCP forwarder.
It exercises an unavailable connection, a restarted store, duplicate results,
signed receipts and a source review. The unit tests also terminate a process
inside a SQLite transaction and verify rollback.
