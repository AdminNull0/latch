#!/bin/sh
set -eu
python -m pytest -q packages/python/tests
node --test packages/node/test/*.test.js
node scripts/cross_lang_invite.mjs
python examples/scoped-handoff/run_demo.py
node examples/scoped-handoff/run_demo_node.mjs
python examples/two-peer/run_demo.py
node examples/two-peer/run_demo_node.mjs
python examples/two-peer/run_demo_tls.py
node examples/two-peer/run_demo_node_tls.mjs
