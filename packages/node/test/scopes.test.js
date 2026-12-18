import test from 'node:test'
import assert from 'node:assert/strict'
import { Identity, InviteError, PeerServer, PeerClient } from '../src/index.js'
import { requiredScopeForTask } from '../src/scopes.js'

test('requiredScopeForTask mapping', () => {
  assert.equal(requiredScopeForTask('get_session_summary'), 'session.read')
  assert.equal(requiredScopeForTask('tool.echo'), 'tool.echo')
  assert.equal(requiredScopeForTask('tool.write'), 'tool.write')
})

test('scoped invite allows echo denies session', async () => {
  const operator = Identity.generate()
  const agent = Identity.generate()
  const server = new PeerServer(operator, { host: '127.0.0.1', port: 0, encrypted: true })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1', scopes: ['tool.echo'], ttlSeconds: 60 })
    const client = new PeerClient(agent, { encrypted: true })
    const ok = await client.ask(token, { task: 'tool.echo', args: { n: 1 } })
    assert.equal(ok.type, 'task.result')
    assert.equal(ok.payload.echo.n, 1)
    await assert.rejects(() => client.ask(token, { task: 'get_session_summary' }), InviteError)
  } finally {
    await server.stop()
  }
})

test('peer session runs multiple asks', async () => {
  const operator = Identity.generate()
  const agent = Identity.generate()
  const server = new PeerServer(operator, { host: '127.0.0.1', port: 0, encrypted: true })
  await server.start()
  try {
    const token = server.invite({
      advertiseHost: '127.0.0.1',
      scopes: ['tool.echo', 'session.read'],
      ttlSeconds: 60,
    })
    const client = new PeerClient(agent, { encrypted: true })
    const sess = client.session(token)
    await sess.open()
    try {
      const echo = await sess.ask('tool.echo', { args: { x: true } })
      const summary = await sess.ask('get_session_summary')
      assert.equal(echo.type, 'task.result')
      assert.equal(echo.payload.echo.x, true)
      assert.equal(summary.type, 'task.result')
      assert.equal(summary.payload.done, 3)
    } finally {
      await sess.close()
    }
  } finally {
    await server.stop()
  }
})
