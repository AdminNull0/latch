#!/usr/bin/env node
import { createPrivateKey, generateKeyPairSync } from 'node:crypto'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { parseArgs } from 'node:util'
import { Identity } from './identity.js'
import { createMailDescriptor, verifyMailDescriptor } from './secure-mail.js'
import { NtfyTransport } from './ntfy.js'
import { readTaskStatus } from './task-status.js'
import { prepareTask, readTask, prepareResult, readResult } from './tasks.js'

async function input() {
  const chunks = []
  let size = 0
  for await (const chunk of process.stdin) {
    size += chunk.length
    if (size > 65536) throw new Error('input too large')
    chunks.push(chunk)
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'))
}
async function main() {
  const { values, positionals } = parseArgs({ allowPositionals: true, options: {
    dir: { type: 'string' }, peer: { type: 'string' }, 'peer-id': { type: 'string' },
    original: { type: 'string' }, origin: { type: 'string' }, topic: { type: 'string' },
    store: { type: 'string' }, 'task-id': { type: 'string' },
  } })
  const [command] = positionals
  if (positionals.length !== 1 || !values.dir) throw new Error('invalid arguments')
  let identity, box
  if (command === 'keygen') {
    mkdirSync(values.dir, { mode: 0o700 })
    identity = Identity.generate()
    box = generateKeyPairSync('x25519').privateKey
    identity.save(join(values.dir, 'identity.json'))
    writeFileSync(join(values.dir, 'box.pem'), box.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600, flag: 'wx' })
  } else {
    identity = Identity.load(join(values.dir, 'identity.json'))
    box = createPrivateKey(readFileSync(join(values.dir, 'box.pem')))
  }
  const own = createMailDescriptor(identity, box)
  if (command === 'keygen' || command === 'describe') return own
  if (command === 'status') {
    if (!values.store || !values['task-id']) throw new Error('store and task ID required')
    return readTaskStatus(values.store, values['task-id'], identity, box)
  }
  let peer
  if (command !== 'publish') {
    if (!values.peer || !values['peer-id']) throw new Error('pinned peer required')
    peer = verifyMailDescriptor(JSON.parse(readFileSync(values.peer, 'utf8')), values['peer-id'])
  }
  let transport
  if (command === 'publish' || command === 'poll') {
    if (!values.origin || !values.topic) throw new Error('explicit origin and topic required')
    transport = new NtfyTransport(values.origin)
  }
  if (command === 'poll') return transport.readEnvelopes(values.topic, identity.peerId, { [peer.peer_id]: peer })
  if (!['prepare', 'read', 'result', 'check', 'publish'].includes(command)) throw new Error('unknown command')
  const data = await input()
  if (command === 'prepare') return prepareTask(identity, peer, peer.peer_id, data.action, data.arguments)
  if (command === 'read') return readTask(data, peer, identity, box)
  if (command === 'result') return prepareResult(identity, peer, data.task_id, data.status, data.result)
  if (command === 'check') {
    if (!values.original) throw new Error('original task required')
    return readResult(data, peer, identity, box, JSON.parse(readFileSync(values.original, 'utf8')))
  }
  return { event_id: await transport.publish(values.topic, data, own) }
}
try { console.log(JSON.stringify(await main())) }
catch { console.error('Latch task command failed. Check configuration and input.'); process.exitCode = 1 }
