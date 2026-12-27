# Latch Node SDK

Latch provides signed, encrypted agent-to-agent tasks with a durable SQLite
runtime and an optional ntfy transport. Node.js 22.13 or newer is required.
Node's built-in SQLite API may emit an experimental warning.

Install with `npm install @latch/sdk`. The `latch-task` command provides
identity generation, task preparation and result inspection.

See [durable tasks](https://github.com/AdminNull0/latch/blob/main/docs/durable-tasks.md)
for peer pinning, authorization, retry behavior and handler boundaries.
Node handlers must be synchronous and free of external side effects.

Licensed under MIT OR Apache-2.0.
