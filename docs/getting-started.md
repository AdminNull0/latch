# Getting started (≈5 minutes)

Latch is an open agent-to-agent P2P SDK: **Ed25519 identity**, **signed scoped expiring invites**, and a **TLS 1.3** channel (lab / L1). You can clone and run this today.

## Requirements

- Python **3.12+**
- Node **22+** (optional, for the Node SDK / cross-lang check)
- Git

## 1. Run tests without a host install

Prefer `PYTHONPATH` (no `pip install` on the machine):

```bash
git clone https://github.com/AdminNull0/latch.git
cd latch
export PYTHONPATH="$PWD/packages/python/src"   # Windows PowerShell: $env:PYTHONPATH = "$PWD\packages\python\src"
cd packages/python
python -m pytest -q
```

Optional for end users who publish locally: `pip install -e ".[dev]"` inside a **project venv** — not a global host install.

## 2. Classic two-peer demo

```bash
python ../../examples/two-peer/run_demo.py
python ../../examples/two-peer/run_demo_tls.py
```

Expect a final line `OK`.

## 3. Scoped capability handoff (the useful demo)

Operator grants a **short-lived** invite with only `tool.echo`. The agent can run that tool; other tasks are denied.

```bash
python ../../examples/scoped-handoff/run_demo.py
```

Expect `SCOPED_HANDOFF_OK` plus `ALLOW` / `DENY` lines.

## 4. Node mirror (optional)

```bash
cd ../../packages/node
npm install
npm test
node ../../examples/scoped-handoff/run_demo_node.mjs
```

## 5. CLI (after `pip install -e .`)

```bash
# Create the client identity and record its peer_id
latch init --path agent.json

# Terminal A — replace CLIENT_PEER_ID with that value
latch serve --subject CLIENT_PEER_ID --scope tool.echo --ttl 120 --host 127.0.0.1 --port 18792

# Terminal B — read the private invite file written by A
cat server.invite | latch ask - --identity agent.json --task tool.echo --arg msg=hello
```

For lower exposure in shell history and process listings, use
`latch ask - --identity agent.json --task tool.echo` and pipe the invite
to stdin instead.
TLS is enabled by default. Use `--revocation-db` with an operator-protected
local SQLite path for durable revocations. Verify the server peer ID through
a trusted channel before using an invite in an application.

## Honesty boundary

| Claim | Status |
|---|---|
| Local / same-host handoff + TLS + scopes | **Yes** |
| Cross-lang invite vectors | **Yes** (`node scripts/cross_lang_invite.mjs`) |
| Docker L1 same-host | **Yes** (not NAT proof) |
| Internet NAT / production mesh / Goose plug-in | **Not yet** |

Next packaging milestone: published PyPI / npm releases (`latch-sdk` / `@latch/sdk` are already named; publish when CI + version tag are ready).
