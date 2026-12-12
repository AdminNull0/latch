# Latch Python SDK (`latch-sdk`)

Protocol v1: Ed25519 identity, signed invites, length-prefixed JSON framing, TCP handoff.

```bash
pip install -e ".[dev]"
pytest
python ../../examples/two-peer/run_demo.py
```

Transport is **cleartext TCP** in v0.1 (local/lab only). Encrypted transport is next.
