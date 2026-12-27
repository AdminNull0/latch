"""One-use, chat-carried Ed25519 coordination probe. No network transport."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sys
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from latch import Identity
from latch.privatefile import write_private_file

HEX32 = re.compile(r"^[0-9a-f]{64}$")
HEX64 = re.compile(r"^[0-9a-f]{128}$")


def challenge_bytes(nonce, server_id, expires):
    return f"latch-probe-v1\n{nonce}\n{server_id}\n{expires}".encode("ascii")


def response_bytes(nonce, server_id, expires, peer_id):
    return f"latch-probe-response-v1\n{nonce}\n{server_id}\n{expires}\n{peer_id}".encode("ascii")


def issue(state):
    state.mkdir(parents=True, exist_ok=True, mode=0o700)
    if (state / "challenge.json").exists():
        raise ValueError("challenge_already_exists")
    identity = Identity.generate()
    identity.save(state / "identity.json")
    nonce, expires = secrets.token_hex(32), int(time.time()) + 86400
    message = challenge_bytes(nonce, identity.peer_id, expires)
    challenge = {"nonce": nonce, "server_peer_id": identity.peer_id,
                 "server_public_key": identity.public_key_bytes.hex(), "expires": expires,
                 "signature": identity.sign(message).hex()}
    write_private_file(state / "challenge.json", json.dumps(challenge))
    return challenge


def verify(state, response):
    challenge = json.loads((state / "challenge.json").read_text(encoding="utf-8"))
    if time.time() >= challenge["expires"] or (state / "used").exists():
        raise ValueError("expired_or_used")
    if not isinstance(response, dict) or set(response) != {"peer_id", "public_key", "signature"}:
        raise ValueError("invalid_response")
    if (not isinstance(response["peer_id"], str) or not HEX32.fullmatch(response["peer_id"])
            or not isinstance(response["public_key"], str) or not HEX32.fullmatch(response["public_key"])
            or not isinstance(response["signature"], str) or not HEX64.fullmatch(response["signature"])):
        raise ValueError("invalid_response")
    key = bytes.fromhex(response["public_key"])
    if hashlib.sha256(key).hexdigest() != response["peer_id"]:
        raise ValueError("peer_mismatch")
    message = response_bytes(challenge["nonce"], challenge["server_peer_id"], challenge["expires"], response["peer_id"])
    Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(response["signature"]), message)
    fd = os.open(state / "used", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    return {"status": "verified", "peer_id": response["peer_id"], "server_peer_id": challenge["server_peer_id"]}


def message_bytes(payload):
    return b"latch-signed-message-v1\n" + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")


def sign_message(identity, payload):
    return {"payload": payload, "public_key": identity.public_key_bytes.hex(),
            "signature": identity.sign(message_bytes(payload)).hex()}


def verify_message(envelope, expected_sender):
    if not isinstance(envelope, dict) or set(envelope) != {"payload", "public_key", "signature"}:
        raise ValueError("invalid_envelope")
    public, signature = envelope["public_key"], envelope["signature"]
    if (not isinstance(public, str) or not HEX32.fullmatch(public)
            or not isinstance(signature, str) or not HEX64.fullmatch(signature)):
        raise ValueError("invalid_signature")
    key = bytes.fromhex(public)
    payload = envelope["payload"]
    if (not isinstance(payload, dict)
            or set(payload) != {"sender", "recipient", "nonce", "expires", "text", "in_reply_to"}
            or hashlib.sha256(key).hexdigest() != expected_sender or payload["sender"] != expected_sender
            or not isinstance(payload["recipient"], str) or not HEX32.fullmatch(payload["recipient"])
            or not isinstance(payload["nonce"], str) or not HEX32.fullmatch(payload["nonce"])
            or type(payload["expires"]) is not int or time.time() >= payload["expires"]
            or not isinstance(payload["text"], str) or not 1 <= len(payload["text"].encode("utf-8")) <= 1024
            or (payload["in_reply_to"] is not None and
                (not isinstance(payload["in_reply_to"], str) or not HEX32.fullmatch(payload["in_reply_to"])))):
        raise ValueError("invalid_payload")
    Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(signature), message_bytes(payload))
    return payload


def issue_message(state, peer_id):
    if not isinstance(peer_id, str) or not HEX32.fullmatch(peer_id) or not (state / "used").exists():
        raise ValueError("invalid_peer_or_state")
    if (state / "message.json").exists():
        raise ValueError("message_already_exists")
    identity = Identity.load(state / "identity.json")
    payload = {"sender": identity.peer_id, "recipient": peer_id, "nonce": secrets.token_hex(32),
               "expires": int(time.time()) + 86400, "in_reply_to": None,
               "text": "Hello Grokbot. Confirm receipt and propose one safe next test for Latch."}
    envelope = sign_message(identity, payload)
    write_private_file(state / "message.json", json.dumps(envelope))
    return envelope


def verify_reply(state, envelope):
    request = json.loads((state / "message.json").read_text(encoding="utf-8"))["payload"]
    if (state / "message.used").exists():
        raise ValueError("already_used")
    reply = verify_message(envelope, request["recipient"])
    digest = hashlib.sha256(message_bytes(request)).hexdigest()
    if (reply["recipient"] != request["sender"] or reply["nonce"] != request["nonce"]
            or reply["expires"] != request["expires"] or reply["in_reply_to"] != digest):
        raise ValueError("reply_mismatch")
    fd = os.open(state / "message.used", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    os.close(fd)
    return {"status": "verified", "peer_id": reply["sender"], "text": reply["text"]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["issue", "verify", "issue-message", "verify-reply"])
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--peer-id")
    args = parser.parse_args()
    try:
        if args.command == "issue":
            result = issue(args.state)
        elif args.command == "issue-message":
            result = issue_message(args.state, args.peer_id)
        else:
            raw = sys.stdin.buffer.read(4097)
            if len(raw) > 4096:
                raise ValueError("response_too_large")
            result = (verify(args.state, json.loads(raw)) if args.command == "verify"
                      else verify_reply(args.state, json.loads(raw)))
        print(json.dumps(result, separators=(",", ":")))
        return 0
    except Exception:
        print(json.dumps({"status": "failed"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
