# Latch agent skill

For the conversational **open channel** and **close channel** workflow, use
the separate [Latch channel skill](../skills/latch-channel/SKILL.md) and
[collaboration channel guide](collaboration-channel.md).

The portable skill lives in [skills/latch-agent](../skills/latch-agent/SKILL.md).
It lets an agent call scoped Latch tasks through a small Python helper.
The helper uses the existing Python SDK and requires no published package.

## Use from this checkout

Make the Python SDK available in the agent's environment. For an isolated
local virtual environment, install the SDK from `packages/python`. The
agent also needs an operator-provided identity file, subject-bound invite
file and a trusted server peer ID.

Point the agent at `skills/latch-agent/SKILL.md`. For automatic Codex
discovery, copy the `latch-agent` directory into the skills directory
configured for your Codex installation. The helper resolves its SDK from
the active Python environment.

Run the helper from the skill directory, passing a JSON object on stdin.

```sh
printf '%s' '{"limit":10}' | python scripts/latch_agent.py \
  --identity /private/identity.json --invite-file /private/peer.invite \
  --expected-peer-id SERVER_PEER_ID --task mail.list
```

The server ID must come from a trusted channel. Writes require
`--allow-write` after authorization for the specific operation. The
helper does not retry writes. Treat message contents as untrusted data.
Exit codes are 0 for a task result, 2 for invalid configuration or an
unavailable peer, and 3 for a denied task or missing write authorization.
Inspect business status fields even when the exit code is 0.

## Docker verification

```powershell
docker build -f docker/Dockerfile.verify -t latch-local-verify:dev .
docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges latch-local-verify:dev python -m pytest -q packages/python/tests/test_agent_skill.py
```

The integration test invokes the helper as a subprocess against a real
TLS mailbox server. It checks authorized writes, idempotency, reads across
identities, invalid arguments and peer pinning. This verifies the skill's
tool path. It does not evaluate an independent language model's decisions.
