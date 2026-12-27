"""Run the installed Latch channel or the SDK from a source checkout."""
from pathlib import Path
import sys

source = Path(__file__).resolve().parents[3] / "packages" / "python" / "src"
if (source / "latch" / "channel.py").is_file():
    sys.path.insert(0, str(source))

from latch.channel import main

if __name__ == "__main__":
    main()
