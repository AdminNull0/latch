"""Map task names to invite scopes (protocol v1)."""

from __future__ import annotations

# Only registered tasks can be authorized.
_TASK_SCOPES: dict[str, str] = {
    "get_session_summary": "session.read",
    "tool.echo": "tool.echo",
}


def required_scope_for_task(task: str, registry: dict[str, str] | None = None) -> str | None:
    """Return the required scope, or None for an unregistered task."""
    if not isinstance(task, str):
        return None
    return (_TASK_SCOPES if registry is None else registry).get(task)


def task_registry(custom: dict[str, str] | None = None) -> dict[str, str]:
    registry = dict(_TASK_SCOPES)
    if custom is not None:
        for task, scope in custom.items():
            if not isinstance(task, str) or not task or not isinstance(scope, str) or not scope:
                raise ValueError("invalid_task_registry")
            registry[task] = scope
    return registry
