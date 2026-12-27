import json
import pathlib
import shutil
import subprocess

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from latch.identity import Identity
from latch.ntfy_transport import NtfyTransport
from latch.secure_mail import descriptor, seal
from latch.task_runtime import TaskRuntime, TaskStore
from latch.trust import TrustStore

ROOT = pathlib.Path(__file__).resolve().parents[3]


def test_rotation_blocks_old_work_and_revocation_is_permanent(tmp_path):
    a, b = Identity.generate(), Identity.generate()
    ka, kb, new = (X25519PrivateKey.generate() for _ in range(3))
    old_desc, new_desc = descriptor(b, kb), descriptor(b, new)
    store = TaskStore(tmp_path / "a.sqlite", a.peer_id)
    trust = TrustStore(store)
    fp = trust.approve(old_desc, b.peer_id)
    runtime = TaskRuntime(store, NtfyTransport(), "test", a, ka, trust, {}, {})
    tid = runtime.submit(b.peer_id, "tool.echo", {})
    with pytest.raises(ValueError):
        trust.rotate(b.peer_id, new_desc, expected_fingerprint="wrong")
    new_fp = trust.rotate(b.peer_id, new_desc, expected_fingerprint=fp)
    assert store.status(tid, a, ka)["state"] == "blocked"
    assert store.deliveries()[0]["state"] == "blocked"
    assert trust.snapshot()[b.peer_id] == new_desc
    with pytest.raises(ValueError):
        trust.rotate(b.peer_id, old_desc, expected_fingerprint=new_fp)
    tid2 = runtime.submit(b.peer_id, "tool.echo", {})
    trust.revoke(b.peer_id, expected_fingerprint=new_fp)
    assert store.status(tid2, a, ka)["state"] == "blocked"
    assert trust.snapshot() == {}
    with pytest.raises(PermissionError):
        runtime.submit(b.peer_id, "tool.echo", {})
    with pytest.raises(ValueError):
        trust.approve(old_desc, b.peer_id)


@pytest.mark.skipif(shutil.which("node") is None, reason="requires Node")
def test_node_python_trust_interoperability(tmp_path):
    a, b = Identity.generate(), Identity.generate()
    old, new = (X25519PrivateKey.generate() for _ in range(2))
    d1, d2 = descriptor(b, old), descriptor(b, new)
    store = TaskStore(tmp_path / "trust.sqlite", a.peer_id)
    trust = TrustStore(store)
    def node(command, **data):
        p = subprocess.run(["node", str(ROOT / "scripts/node_trust_probe.mjs")],
                           input=json.dumps({"path": store.path, "owner": a.peer_id,
                                             "command": command, **data}),
                           capture_output=True, text=True, timeout=30)
        assert p.returncode == 0, p.stderr
        return json.loads(p.stdout)
    fp = node("approve", peer=b.peer_id, descriptor=d1)
    assert trust.snapshot()[b.peer_id] == d1
    fp2 = node("rotate", peer=b.peer_id, descriptor=d2, fingerprint=fp)
    assert trust.snapshot()[b.peer_id] == d2
    trust.revoke(b.peer_id, expected_fingerprint=fp2)
    assert node("snapshot") == {}
