"""Local configuration for command types, task grants, and macros."""
from __future__ import annotations

import json
from pathlib import Path

from .commands import REGISTRY, TypeRegistry

DEFAULT_TYPES = ["latch.message.v1", "latch.context.v1"]
LOCAL_ACTIONS = {"tool.echo", "review.python", "task.cancel"}


def defaults():
    return {"v": 1, "types": list(DEFAULT_TYPES), "actions": [], "extensions": {}, "macros": {}}


def validate_policy(value):
    if (not isinstance(value, dict) or set(value) != {"v", "types", "actions", "extensions", "macros"}
            or type(value["v"]) is not int or value["v"] != 1
            or not isinstance(value["types"], list) or not isinstance(value["actions"], list)
            or not isinstance(value["extensions"], dict) or not isinstance(value["macros"], dict)
            or len(value["extensions"]) > 32 or len(value["macros"]) > 32
            or len(value["types"]) > 64 or len(value["actions"]) > 32
            or any(not isinstance(x, str) or x not in LOCAL_ACTIONS for x in value["actions"])):
        raise ValueError("invalid command policy")
    registry = TypeRegistry()
    for name, schema in value["extensions"].items():
        if not isinstance(schema, dict) or set(schema) != {"required", "optional"}:
            raise ValueError("invalid extension")
        registry.register(name, schema["required"], schema["optional"])
    if any(not isinstance(x, str) or x not in registry.schemas for x in value["types"]):
        raise ValueError("unknown type in policy")
    return registry


def load_policy(root):
    path = Path(root) / "commands.json"
    if not path.exists():
        value = defaults()
    else:
        if path.stat().st_size > 32768:
            raise ValueError("command policy too large")
        value = json.loads(path.read_text(encoding="utf-8"))
    return value, validate_policy(value)
