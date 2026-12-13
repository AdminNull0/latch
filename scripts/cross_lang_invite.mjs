#!/usr/bin/env node
/**
 * Cross-language invite conformance:
 * 1) Python creates invite → Node verifies
 * 2) Node creates invite → Python verifies
 * Exit 0 only if both pass.
 */
import { spawnSync } from 'node:child_process'
import { writeFileSync, unlinkSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { Identity, createInvite, verifyInvite } from '../packages/node/src/identity.js'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const py = join(root, 'packages', 'python', 'src')

function runPython(code) {
  const r = spawnSync('python', ['-c', code], {
    encoding: 'utf8',
    env: { ...process.env, PYTHONPATH: py },
  })
  if (r.status !== 0) {
    throw new Error(`python failed: ${r.stderr || r.stdout}`)
  }
  return (r.stdout || '').trim()
}

// Python → Node
const pyOut = runPython(`
from latch.identity import Identity, create_invite
import json
ident = Identity.generate()
token = create_invite(ident, host="127.0.0.1", port=18792)
print(json.dumps({"token": token, "peer_id": ident.peer_id}))
`)
const pyInvite = JSON.parse(pyOut)
const fromPy = verifyInvite(pyInvite.token)
if (fromPy.peer_id !== pyInvite.peer_id) throw new Error('python→node peer_id mismatch')
console.log('python→node OK', fromPy.peer_id.slice(0, 12))

// Node → Python
const nodeIdent = Identity.generate()
const nodeToken = createInvite(nodeIdent, { host: '127.0.0.1', port: 18792 })
const pyVerify = runPython(`
from latch.identity import verify_invite
import json, sys
token = ${JSON.stringify(nodeToken)}
payload = verify_invite(token)
print(json.dumps({"peer_id": payload["peer_id"], "scopes": payload["scopes"]}))
`)
const fromNode = JSON.parse(pyVerify)
if (fromNode.peer_id !== nodeIdent.peerId) throw new Error('node→python peer_id mismatch')
console.log('node→python OK', fromNode.peer_id.slice(0, 12))
console.log('CROSS_LANG_OK')
