# Latch Python SDK (`latch-sdk`)

Wire protocol v2: Ed25519 client authentication, signed scoped expiring invites,
length-prefixed JSON and pinned **TLS 1.3**. See the root specification for migration.

```bash
export PYTHONPATH="$PWD/src"   # or: pip install -e ".[dev]" inside a project venv only
python -m pytest -q
python ../../examples/two-peer/run_demo_tls.py
python ../../examples/scoped-handoff/run_demo.py
```

CLI (after a project venv install, not a global host install):

```bash
latch init --path agent.json
# Replace CLIENT_PEER_ID with the printed peer_id
latch serve --subject CLIENT_PEER_ID --scope tool.echo --ttl 120 --host 127.0.0.1
# Pipe server.invite to stdin, then send EOF
latch ask - --identity agent.json --task tool.echo --arg msg=hi
```


Cleartext TCP remains available for local lab only; prefer `--tls` for demos.
