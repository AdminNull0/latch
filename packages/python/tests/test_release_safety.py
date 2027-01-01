"""Release archives must reject secret files and unsafe paths."""
from pathlib import Path
import runpy


def test_release_archive_path_filter():
    root = Path(__file__).resolve().parents[3]
    safe = runpy.run_path(str(root / "scripts/verify_release.py"))["safe"]
    for name in ("../secret", "/etc/passwd", "C:/secret", "package\\secret", "package/identity.json",
                 "package/box.json", "package/ratchet-key.json", "package/.env.production",
                 "package/state.sqlite-wal", "package/private.key", "package/peer.invite"):
        assert not safe(name), name
    assert safe("package/src/ratchet.js")
