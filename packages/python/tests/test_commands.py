import base64
import json
from pathlib import Path
import subprocess

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.commands import TypeRegistry, expand_macro, parse_command, typed
from latch.command_policy import defaults, validate_policy
from latch.identity import Identity
from latch.secure_mail import descriptor, open_envelope, seal


def node(value):
    root = Path(__file__).resolve().parents[3]
    result = subprocess.run(["node", str(root / "scripts/command_interop.mjs")],
                            input=json.dumps(value), text=True, capture_output=True, check=True)
    return json.loads(result.stdout)


@pytest.mark.parametrize("command", [
    "hello", "/msg /literal", "/context parser tests passed", "/secret vault-ref:build-token",
    '/task review.python {"source":"x = -1"}', '/type org.example.patch.v1 {"diff":"change"}',
    "/server status", "/label Codex",
    "/open", "/macro review-parser", "/help", "/inbox",
    "/ack 123e4567-e89b-42d3-a456-426614174000",
])
def test_command_interop(command):
    assert node({"op": "parse", "text": command}) == parse_command(command)


def test_invalid_and_extensions():
    for command in ("/unknown hi", '/task review.python {"a":1,"a":2}', "/secret a password", "/context"):
        with pytest.raises(ValueError):
            parse_command(command)
    registry = TypeRegistry()
    registry.register("org.example.patch.v1", {"diff": "text"}, {"label": "label"})
    assert typed("org.example.patch.v1", {"diff": "change"}, registry)["body"]["diff"] == "change"
    with pytest.raises(ValueError):
        registry.validate({"type": "org.example.patch.v1", "body": {"diff": "x", "run": True}})
    with pytest.raises(ValueError):
        validate_policy({**defaults(), "types": ["unknown"]})
    with pytest.raises(ValueError):
        registry.register("latch.override.v1", {"x": "text"})


def test_shared_vectors():
    root = Path(__file__).resolve().parents[3]
    vectors = json.loads((root / "spec/command-vectors.v1.json").read_text(encoding="utf-8"))
    schema = json.loads((root / "spec/command-types.v1.json").read_text(encoding="utf-8"))
    assert set(schema["properties"]["type"]["enum"]) == {
        "latch.message.v1", "latch.context.v1", "latch.secret_ref.v1", "latch.review.v1",
        "latch.artifact_ref.v1", "latch.progress.v1", "latch.cancel.v1"}
    from latch.commands import REGISTRY
    actual = []
    for vector in vectors:
        try:
            REGISTRY.validate(vector["value"])
            actual.append(True)
        except ValueError:
            actual.append(False)
    assert actual == [v["valid"] for v in vectors]
    assert node({"op": "vectors", "values": [v["value"] for v in vectors]}) == actual


def test_macro_interop():
    macros = {"review": {"parameters": {"source": "text"}, "steps": [
        {"command": "task", "arguments": {"action": "review.python", "arguments": {"source": "\u0024{source}"}}},
        {"command": "send", "arguments": {"type": "latch.message.v1", "body": {"text": "Review requested"}}},
    ]}}
    params = {"source": "x = 1"}
    expected = expand_macro("review", params, macros)
    assert node({"op": "macro", "name": "review", "parameters": params, "macros": macros}) == expected
    with pytest.raises(ValueError):
        expand_macro("review", {"source": "x", "extra": "y"}, macros)


def test_sealed_command_interop():
    a, b = Identity.generate(), Identity.generate()
    ak, bk = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    ad, bd = descriptor(a, ak), descriptor(b, bk)
    session = "123e4567-e89b-42d3-a456-426614174000"
    value = typed("latch.context.v1", {"label": "review", "text": "café"})
    packet = {"v": 1, "session": session, "kind": "typed", "label": "Codex", "body": value, "reply": None}
    env = seal(a, bd, b.peer_id, json.dumps(packet))
    def key(k):
        return base64.b64encode(k.private_bytes(serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption())).decode()
    opened = node({"op": "open", "seed": b.seed.hex(), "box": key(bk), "peer": ad,
                   "session": session, "envelope": env})
    assert opened == packet
    env2 = node({"op": "seal", "seed": a.seed.hex(), "box": key(ak), "peer": bd,
                 "session": session, "label": "Codex", "value": value})
    assert json.loads(open_envelope(env2, ad, b, bk)) == packet
