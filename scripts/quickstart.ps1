# Latch 5-minute quickstart (Windows PowerShell)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location "$Root\packages\python"
python -m pip install -e ".[dev]" -q
python -m pytest -q
python ..\..\examples\two-peer\run_demo_tls.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python ..\..\examples\scoped-handoff\run_demo.py
exit $LASTEXITCODE
