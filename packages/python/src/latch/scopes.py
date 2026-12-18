"""Map task names to invite scopes (protocol v1)."""

from __future__ import annotations

# Built-in tasks → required scope. Unknown tasks fall back to session.read
# for backward compatibility with early demos; prefer explicit tool.* scopes.
_TASK_SCOPES: dict[str, str] = {
    "get_session_summary": "session.read",
    "tool.echo": "tool.echo",
}


def required_scope_for_task(task: str) -> str:
    """Return the invite scope a client must hold to run ``task``."""
    if not task or not isinstance(task, str):
        return "session.read"
    if task in _TASK_SCOPES:
        return _TASK_SCOPES[task]
    # tool.foo requires scope tool.foo
    if task.startswith("tool."):
        return task
    return "session.read"
