"""Authenticated channel capability advertisements. Digests describe data schemas only."""
from __future__ import annotations

import re

COMMANDS = "latch.commands.v2"
TASKS = "latch.tasks.v1"
TEXT = "latch.text.v1"
_NAME = re.compile(r"[a-z][a-z0-9_.-]{0,63}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")


def advertisement(registry, policy, legacy=False):
    features = [COMMANDS, TASKS] + ([TEXT] if legacy else [])
    return {"features": features, "types": registry.fingerprints(policy["types"])}


def validate_advertisement(body):
    if (not isinstance(body, dict) or set(body) != {"features", "types", "revision"}
            or type(body["revision"]) is not int or not 1 <= body["revision"] <= 2**53 - 1
            or not isinstance(body["features"], list) or not 1 <= len(body["features"]) <= 3
            or any(not isinstance(f, str) or f not in (COMMANDS, TASKS, TEXT) for f in body["features"])
            or len(set(body["features"])) != len(body["features"]) or COMMANDS not in body["features"]
            or not isinstance(body["types"], dict) or len(body["types"]) > 16
            or any(not isinstance(n, str) or not _NAME.fullmatch(n)
                   or not isinstance(h, str) or not _HASH.fullmatch(h)
                   for n, h in body["types"].items())):
        raise ValueError("invalid capability advertisement")
    return body
