# Latch quickstart (Windows) — no host pip install.
# Uses PYTHONPATH against packages/python/src (hackathon-factory: no-local-installs).
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Src = Join-Path $Root "packages\python\src"
$env:PYTHONPATH = $Src
Set-Location (Join-Path $Root "packages\python")
python -m pytest -q
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python ..\..\examples\two-peer\run_demo_tls.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
python ..\..\examples\scoped-handoff\run_demo.py
exit $LASTEXITCODE
