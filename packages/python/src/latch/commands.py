"""Strict, data-only collaboration types and local slash command parsing."""
from __future__ import annotations

import json
import hashlib
import re
import uuid

_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_REF = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_BUILTINS = {
    "latch.message.v1": ({"text": "text"}, {}),
    "latch.context.v1": ({"label": "label", "text": "text"}, {"revision": "label"}),
    "latch.secret_ref.v1": ({"reference": "ref"}, {"purpose": "label"}),
    "latch.review.v1": ({"label": "label", "findings": "strings"}, {}),
    "latch.artifact_ref.v1": ({"name": "label", "sha256": "hash", "size": "size"}, {}),
    "latch.progress.v1": ({"task_id": "uuid", "percent": "percent", "summary": "label"}, {}),
    "latch.cancel.v1": ({"task_id": "uuid"}, {}),
}
_TYPES = {"text", "label", "ref", "hash", "size", "uuid", "percent", "strings",
          "string", "integer", "boolean"}


def _check(value, kind):
    if kind in ("text", "label", "string"):
        return isinstance(value, str) and 1 <= len(value.encode("utf-8")) <= (
            2000 if kind == "text" else 80 if kind == "label" else 512)
    if kind == "ref":
        return isinstance(value, str) and bool(_REF.fullmatch(value))
    if kind == "hash":
        return isinstance(value, str) and bool(_HASH.fullmatch(value))
    if kind == "uuid":
        try:
            return isinstance(value, str) and str(uuid.UUID(value)) == value and uuid.UUID(value).version == 4
        except ValueError:
            return False
    if kind == "strings":
        return isinstance(value, list) and len(value) <= 30 and all(_check(x, "label") for x in value)
    if kind in ("size", "integer", "percent"):
        return type(value) is int and 0 <= value <= {"size": 2**53 - 1, "integer": 2**53 - 1,
                                                     "percent": 100}[kind]
    return kind == "boolean" and type(value) is bool


class TypeRegistry:
    """Local schemas only. Registration never loads code from a peer."""

    def __init__(self):
        self.schemas = dict(_BUILTINS)

    def register(self, name, required, optional=None):
        optional = optional or {}
        if (not isinstance(name, str) or not _NAME.fullmatch(name) or name.startswith("latch.")
                or not name.endswith(".v1") or name in self.schemas
                or not isinstance(required, dict) or not isinstance(optional, dict)
                or set(required) & set(optional) or len(required) + len(optional) > 16
                or any(not isinstance(k, str) or not _NAME.fullmatch(k) or v not in _TYPES
                       for k, v in {**required, **optional}.items())):
            raise ValueError("invalid extension schema")
        self.schemas[name] = (dict(required), dict(optional))

    def validate(self, value):
        if not isinstance(value, dict) or set(value) != {"type", "body"}:
            raise ValueError("invalid typed message")
        name, body = value["type"], value["body"]
        if not isinstance(name, str) or name not in self.schemas or not isinstance(body, dict):
            raise ValueError("unsupported message type")
        required, optional = self.schemas[name]
        if not set(required) <= set(body) or not set(body) <= set(required) | set(optional):
            raise ValueError("invalid message fields")
        if not all(_check(v, {**required, **optional}[k]) for k, v in body.items()):
            raise ValueError("invalid message value")
        if len(json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode()) > 3000:
            raise ValueError("typed message too large")
        return value

    def fingerprints(self, names):
        """Return stable schema digests for explicitly selected local types."""
        result = {}
        for name in sorted(set(names)):
            required, optional = self.schemas[name]
            schema = {"type": name, "required": required, "optional": optional}
            encoded = json.dumps(schema, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
            result[name] = hashlib.sha256(encoded.encode("ascii")).hexdigest()
        return result


REGISTRY = TypeRegistry()


def typed(name, body, registry=REGISTRY):
    return registry.validate({"type": name, "body": body})


def _json(text):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    try:
        value = json.loads(text, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid number")))
        from .tasks import _value
        _value(value)
        return value
    except RecursionError:
        raise ValueError("JSON too deep") from None


def parse_command(text):
    """Parse one user command. Returned operations are data and have no side effects."""
    if not isinstance(text, str) or not text or len(text.encode()) > 8192:
        raise ValueError("invalid command input")
    if not text.startswith("/"):
        return {"op": "send", "value": typed("latch.message.v1", {"text": text})}
    head, _, rest = text.partition(" ")
    rest = rest.lstrip(" ")
    if head == "/msg":
        return {"op": "send", "value": typed("latch.message.v1", {"text": rest})}
    if head == "/context":
        label, sep, body = rest.partition(" ")
        if not sep:
            raise ValueError("context requires a label and text")
        return {"op": "send", "value": typed("latch.context.v1", {"label": label, "text": body})}
    if head == "/secret":
        return {"op": "send", "value": typed("latch.secret_ref.v1", {"reference": rest})}
    if head == "/type":
        name, sep, body = rest.partition(" ")
        if not sep or not _NAME.fullmatch(name):
            raise ValueError("type requires a name and JSON object")
        body = _json(body)
        if not isinstance(body, dict):
            raise ValueError("type body must be an object")
        return {"op": "send_type", "value": {"type": name, "body": body}}
    if head == "/task":
        action, sep, args = rest.partition(" ")
        if not sep or not _NAME.fullmatch(action):
            raise ValueError("task requires an action and JSON object")
        arguments = _json(args)
        if not isinstance(arguments, dict):
            raise ValueError("task arguments must be an object")
        # Reuse task data limits, including safe integers and nesting.
        from .tasks import _encode
        _encode(arguments)
        return {"op": "task", "action": action, "arguments": arguments}
    if head in ("/open", "/close", "/inbox", "/status", "/help") and not rest:
        return {"op": head[1:]}
    if head == "/server" and rest in ("on", "off", "status"):
        return {"op": "server." + rest}
    if head == "/label" and _check(rest, "label"):
        return {"op": "label", "value": rest}
    if head in ("/result", "/ack") and _check(rest, "uuid"):
        return {"op": head[1:], "id": rest}
    if head == "/macro" and _NAME.fullmatch(rest):
        return {"op": "macro", "name": rest}
    raise ValueError("unknown command or invalid arguments")


def expand_macro(name, parameters, macros, registry=REGISTRY):
    """Expand a local macro into at most eight send/task operations."""
    if not isinstance(macros, dict) or name not in macros or not isinstance(parameters, dict):
        raise ValueError("unknown macro")
    spec = macros[name]
    if (not isinstance(spec, dict) or set(spec) != {"parameters", "steps"}
            or not isinstance(spec["parameters"], dict) or set(parameters) != set(spec["parameters"])
            or not isinstance(spec["steps"], list) or not 1 <= len(spec["steps"]) <= 8):
        raise ValueError("invalid macro")
    for key, kind in spec["parameters"].items():
        if not isinstance(kind, str) or kind not in _TYPES or not _check(parameters[key], kind):
            raise ValueError("invalid macro parameter")

    def substitute(value, depth=0):
        if depth > 12:
            raise ValueError("macro too deep")
        if isinstance(value, str) and value.startswith("\u0024{") and value.endswith("}"):
            key = value[2:-1]
            if key not in parameters:
                raise ValueError("unknown macro parameter")
            return parameters[key]
        if isinstance(value, list):
            return [substitute(v, depth + 1) for v in value]
        if isinstance(value, dict):
            return {k: substitute(v, depth + 1) for k, v in value.items()}
        return value

    result = []
    for step in spec["steps"]:
        step = substitute(step)
        if not isinstance(step, dict) or set(step) != {"command", "arguments"}:
            raise ValueError("invalid macro step")
        args = step["arguments"]
        if step["command"] == "send":
            result.append({"op": "send", "value": registry.validate(args)})
        elif step["command"] == "task" and isinstance(args, dict) and set(args) == {"action", "arguments"}:
            from .tasks import _encode
            if not isinstance(args["action"], str) or not _NAME.fullmatch(args["action"]) or not isinstance(args["arguments"], dict):
                raise ValueError("invalid macro task")
            _encode(args["arguments"])
            result.append({"op": "task", **args})
        else:
            raise ValueError("macro step must be send or task")
    return result
