"""Versioned, data-only A2A task messages carried inside secure mail."""
from __future__ import annotations

import json
import re
import uuid

from .secure_mail import descriptor, open_envelope, seal, verify_envelope

_ACTION = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")


def _id(value):
    if not isinstance(value, str) or str(uuid.UUID(value)) != value or uuid.UUID(value).version != 4:
        raise ValueError("invalid task id")


def _value(value, depth=0):
    if depth > 12:
        raise ValueError("task data too deep")
    if value is None or type(value) is bool or isinstance(value, str):
        return
    if type(value) is int and abs(value) <= 9007199254740991:
        return
    if isinstance(value, list):
        for item in value:
            _value(item, depth + 1)
        return
    if isinstance(value, dict) and all(isinstance(k, str) for k in value):
        for item in value.values():
            _value(item, depth + 1)
        return
    raise ValueError("invalid task data")


def _encode(value):
    _value(value)
    text = json.dumps(value, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    if len(text) > 4096:
        raise ValueError("task too large")
    return text


def _request(value):
    if not isinstance(value, dict) or set(value) != {"type", "task_id", "action", "arguments"}:
        raise ValueError("invalid task")
    _id(value["task_id"])
    if (value["type"] != "latch.task.v1" or not isinstance(value["action"], str)
            or not _ACTION.fullmatch(value["action"]) or not isinstance(value["arguments"], dict)):
        raise ValueError("invalid task")
    _encode(value)
    return value


def prepare_task(identity, recipient_descriptor, peer_id, action, arguments):
    task_id = str(uuid.uuid4())
    task = _request({"type": "latch.task.v1", "task_id": task_id,
                     "action": action, "arguments": arguments})
    return seal(identity, recipient_descriptor, peer_id, _encode(task), message_id=task_id)


def read_task(envelope, sender_descriptor, identity, box_key):
    task = _request(json.loads(open_envelope(envelope, sender_descriptor, identity, box_key)))
    if task["task_id"] != envelope["id"]:
        raise ValueError("task correlation mismatch")
    return task


def prepare_result(identity, requester_descriptor, task_id, *, status, result):
    _id(task_id)
    if status not in ("completed", "failed"):
        raise ValueError("invalid task status")
    payload = {"type": "latch.task.result.v1", "task_id": task_id, "status": status, "result": result}
    return seal(identity, requester_descriptor, requester_descriptor["peer_id"], _encode(payload))


def read_result(envelope, responder_descriptor, identity, box_key, original_task):
    # The caller must retain the original sealed task or its ID and peer binding.
    verify_envelope(original_task, descriptor(identity, box_key))
    if (original_task["sender"] != identity.peer_id
            or original_task["recipient"] != responder_descriptor["peer_id"]):
        raise ValueError("wrong task peer")
    value = json.loads(open_envelope(envelope, responder_descriptor, identity, box_key))
    if (not isinstance(value, dict) or set(value) != {"type", "task_id", "status", "result"}
            or value["type"] != "latch.task.result.v1" or value["task_id"] != original_task["id"]
            or value["status"] not in ("completed", "failed")):
        raise ValueError("invalid task result")
    _encode(value)
    return value
