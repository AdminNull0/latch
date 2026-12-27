"""Deterministic regression corpus for hostile wire inputs."""

import random
import socket
import struct

import pytest

from latch.framing import read_frame
from latch.identity import Identity, InviteError, create_invite, verify_invite
from latch.stun import binding_response


def test_malformed_frame_corpus():
    rng = random.Random(854903)
    bodies = [b"null", b"[]", b'{"x":NaN}', b'{"x":1e999}', b"[" * 1000,
              b'{"x":' + b"[" * 40 + b"0" + b"]" * 40 + b"}"]
    bodies.extend(b"\xff" + rng.randbytes(rng.randrange(1, 128)) for _ in range(300))
    for body in bodies:
        left, right = socket.socketpair()
        try:
            left.sendall(struct.pack(">I", len(body)) + body)
            with pytest.raises((ValueError, UnicodeError)):
                read_frame(right)
        finally:
            left.close()
            right.close()


def test_invite_mutations_are_rejected():
    rng = random.Random(2341)
    token = create_invite(Identity.generate(), host="127.0.0.1", port=1234)
    for _ in range(300):
        index = rng.randrange(len(token))
        replacement = "A" if token[index] != "A" else "B"
        mutated = token[:index] + replacement + token[index + 1:]
        with pytest.raises(InviteError):
            verify_invite(mutated)


def test_stun_random_datagrams_are_bounded():
    rng = random.Random(123)
    for _ in range(1000):
        data = rng.randbytes(rng.randrange(0, 1500))
        response = binding_response(data, ("127.0.0.1", 1234))
        assert response is None or len(response) <= len(data) + 12
