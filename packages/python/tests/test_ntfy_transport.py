import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import descriptor, seal


def test_origin_and_topic_validation():
    for origin in ("http://ntfy.sh", "https://user:pass@ntfy.sh", "https://ntfy.sh/path",
                   "https://ntfy.sh?x=1"):
        with pytest.raises(ValueError):
            NtfyTransport(origin)
    with pytest.raises(ValueError):
        NtfyTransport("http://127.0.0.1:8080")
    transport = NtfyTransport("http://127.0.0.1:8080", allow_local_http=True)
    for topic in ("../x", "a?b", "", "a" * 65):
        with pytest.raises(ValueError):
            transport._url(topic)


def test_oversized_envelope_rejected_before_network():
    a, b = Identity.generate(), Identity.generate()
    ka, kb = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    da, db = descriptor(a, ka), descriptor(b, kb)
    envelope = seal(a, db, b.peer_id, "x" * 4096)
    with pytest.raises(ValueError, match="exceeds"):
        NtfyTransport().publish("test", envelope, da)
