"""Python and Node independently seal and open real HPKE envelopes."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from latch.channel import Channel, pair, setup
from latch.secure_mail import open_envelope, seal


def test_python_node_secure_mail_both_directions(tmp_path):
    first = setup(tmp_path / "a", "A")
    second = setup(tmp_path / "b", "B", first, first["descriptor"]["peer_id"])
    pair(tmp_path / "a", second, second["descriptor"]["peer_id"])
    a, b = Channel(tmp_path / "a"), Channel(tmp_path / "b")
    envelope = seal(a.identity, b.public, b.identity.peer_id, "café 🥒")
    node_root = Path(os.environ.get("LATCH_NODE_ROOT", Path(__file__).resolve().parents[2] / "node"))
    probe = node_root / "test/mail-interop-probe.mjs"
    if not shutil.which("node") or not probe.is_file():
        pytest.skip("requires the Node SDK test probe")
    response = subprocess.run(["node", str(probe)], input=json.dumps({
        "root": str(b.root), "sender": a.public, "envelope": envelope,
    }), capture_output=True, text=True, timeout=20, check=True)
    result = json.loads(response.stdout)
    assert result["descriptor"] == b.public
    assert result["plaintext"] == "café 🥒"
    assert result["rejected"] is True
    assert open_envelope(result["reply"], b.public, a.identity, a.box) == "café 🥒 / node"
