"""Private files for operator-managed runtime state."""

import os
import tempfile
from pathlib import Path


def write_private_file(path: str | Path, text: str) -> None:
    """Atomically replace an operator-owned file with mode 0600 on POSIX."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, temporary = tempfile.mkstemp(dir=target.parent, prefix=".latch-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
