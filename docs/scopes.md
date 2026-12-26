# Invite scopes (v1)

Scopes are **capability strings** on a signed invite. A peer may only run tasks whose required scope appears in `invite.scopes`.

## Built-in mapping

| Task | Required scope |
|---|---|
| `get_session_summary` | `session.read` |
| `tool.echo` | `tool.echo` |
| `tool.<name>` | `tool.<name>` (same string) |
| anything else | `session.read` (compat default) |

Enforced in:

- Client: before connect / before each session ask  
- Server: on every `task.request`

## Issuing narrow invites

```bash
# Prefer TLS + short TTL + least privilege
latch serve --tls --scope tool.echo --ttl 120 --host 127.0.0.1
```

Or in code: `server.invite(advertise_host=..., scopes=["tool.echo"], ttl_seconds=120)`.

## Errors

| Code | Meaning |
|---|---|
| `scope_not_granted:<scope>` | Client rejected before/at ask |
| `scope_denied` (payload) | Server rejected a task on an open session, even if the client skipped its own check |
| `tls_cert_required` | Encrypted client invite has no pinned server certificate |
| `peer_mismatch` | TLS certificate identity does not match invite `peer_id` |
