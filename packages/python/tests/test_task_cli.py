import json
import pathlib
import shutil
import subprocess

import pytest

pytest.importorskip("cryptography.hazmat.primitives.hpke")
ROOT = pathlib.Path(__file__).resolve().parents[3]


def cli(runtime, command, directory, data=None, **options):
    prefix = (["node", str(ROOT / "packages/node/src/task-cli.js")] if runtime == "node"
              else ["python", "-m", "latch.task_cli"])
    args = prefix + [command, "--dir", str(directory)]
    for key, value in options.items():
        args += ["--" + key.replace("_", "-"), str(value)]
    p = subprocess.run(args, input=json.dumps(data) if data is not None else "",
                       text=True, capture_output=True, timeout=30)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


@pytest.mark.skipif(shutil.which("node") is None, reason="Node is required")
def test_cli_cross_runtime(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    da = cli("python", "keygen", a)
    db = cli("node", "keygen", b)
    pa, pb = tmp_path / "a.json", tmp_path / "b.json"
    pa.write_text(json.dumps(da))
    pb.write_text(json.dumps(db))
    request = cli("python", "prepare", a, {"action": "tool.echo", "arguments": {"text": "test"}},
                  peer=pb, peer_id=db["peer_id"])
    task = cli("node", "read", b, request, peer=pa, peer_id=da["peer_id"])
    result = cli("node", "result", b, {"task_id": task["task_id"], "status": "completed",
                                      "result": task["arguments"]}, peer=pa, peer_id=da["peer_id"])
    original = tmp_path / "task.json"
    original.write_text(json.dumps(request))
    checked = cli("python", "check", a, result, peer=pb, peer_id=db["peer_id"], original=original)
    assert checked["result"] == {"text": "test"}
