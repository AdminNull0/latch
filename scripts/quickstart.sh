#!/usr/bin/env bash
# Latch 5-minute quickstart (Unix)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT/packages/python"
python -m pip install -e ".[dev]" -q
python -m pytest -q
python ../../examples/two-peer/run_demo_tls.py
python ../../examples/scoped-handoff/run_demo.py
