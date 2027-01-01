#!/bin/sh
set -eu

# Keep audit tooling separate from the environment being assessed.
python -m venv /tmp/latch-audit
/tmp/latch-audit/bin/python -m pip install --quiet --disable-pip-version-check pip-audit==2.10.1
# Audit installed distribution metadata without the local, unpublished SDK.
# Strict mode must still reject any other dependency that cannot be audited.
python - <<'PY'
from pathlib import Path
import shutil

source = Path('/usr/local/lib/python3.12/site-packages')
target = Path('/tmp/latch-audit-metadata')
target.mkdir()
local = list(source.glob('latch_sdk-*.dist-info'))
if len(local) != 1:
    raise SystemExit('Expected exactly one local latch-sdk distribution')
for item in source.glob('*.dist-info'):
    if item != local[0]:
        shutil.copytree(item, target / item.name)
PY
/tmp/latch-audit/bin/pip-audit --strict --progress-spinner off --path /tmp/latch-audit-metadata
