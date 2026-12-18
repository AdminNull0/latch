#!/usr/bin/env bash
# Latch quickstart (Unix) — no host pip install.
# Uses PYTHONPATH against packages/python/src.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PYTHONPATH="$ROOT/packages/python/src"
cd "$ROOT/packages/python"
python -m pytest -q
python ../../examples/two-peer/run_demo_tls.py
python ../../examples/scoped-handoff/run_demo.py
