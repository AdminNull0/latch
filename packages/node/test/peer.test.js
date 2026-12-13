import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Identity } from '../src/identity.js'
import { PeerClient, PeerServer } from '../src/peer.js'

test('two peers local cleartext', async () => {
  const grok = Identity.generate()
  const claude = Identity.generate()
  const server = new PeerServer(grok, { host: '127.0.0.1', port: 0, encrypted: false })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1' })
    const result = await new PeerClient(claude, { encrypted: false }).ask(token)
    assert.equal(result.type, 'task.result')
    assert.equal(result.payload.done, 3)
  } finally {
    await server.stop()
  }
})

test('two peers local TLS', async () => {
  const grok = Identity.generate()
  const claude = Identity.generate()
  const server = new PeerServer(grok, { host: '127.0.0.1', port: 0, encrypted: true })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1' })
    const result = await new PeerClient(claude, { encrypted: true }).ask(token)
    assert.equal(result.type, 'task.result')
    assert.equal(result.payload.done, 3)
    assert.equal(result.payload.errors, 1)
  } finally {
    await server.stop()
  }
})
