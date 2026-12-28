"""Entry point for the experimental encrypted DHT chunk transport."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from chunked import main

if __name__ == "__main__":
    main()
