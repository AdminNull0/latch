# Latch Python SDK (`latch-sdk`)

Protocol v1: Ed25519 identity, signed **scoped** expiring invites, length-prefixed JSON framing, TCP or **TLS 1.3** handoff.

```bash
export PYTHONPATH="$PWD/src"   # or: pip install -e ".[dev]" inside a project venv only
python -m pytest -q
python ../../examples/two-peer/run_demo_tls.py
python ../../examples/scoped-handoff/run_demo.py
```

CLI (after a project venv install, not a global host install):

```bash
latch serve --tls --scope tool.echo --ttl 120 --host 127.0.0.1
latch ask "<invite>" --tls --task tool.echo --arg msg=hi
```


Cleartext TCP remains available for local lab only; prefer `--tls` for demos.
