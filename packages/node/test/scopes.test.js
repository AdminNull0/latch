import test from 'node:test'
import assert from 'node:assert/strict'
import net from 'node:net'
import { Identity, InviteError, PeerServer, PeerClient, readFrame, writeFrame } from '../src/index.js'
import { requiredScopeForTask } from '../src/scopes.js'
import { handshakeMessage } from '../src/security.js'

test('requiredScopeForTask mapping', () => {
  assert.equal(requiredScopeForTask('get_session_summary'), 'session.read')
  assert.equal(requiredScopeForTask('tool.echo'), 'tool.echo')
  assert.equal(requiredScopeForTask('tool.write'), null)
})

test('scoped invite allows echo denies session', async () => {
  const operator = Identity.generate()
  const agent = Identity.generate()
  const server = new PeerServer(operator, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: true })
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
  const server = new PeerServer(operator, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: true })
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
      assert.equal(summary.payload.client_peer_id, agent.peerId)
    } finally {
      await sess.close()
    }
  } finally {
    await server.stop()
  }
})

test('server enforces scope when client skips its own check', async () => {
  const operator = Identity.generate()
  const agent = Identity.generate()
  const server = new PeerServer(operator, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: false })
  const [, port] = await server.start()
  const sock = net.connect({ host: '127.0.0.1', port })
  try {
    await new Promise((resolve, reject) => {
      sock.once('connect', resolve)
      sock.once('error', reject)
    })
    const token = server.invite({ advertiseHost: '127.0.0.1', scopes: ['tool.echo'] })
    writeFrame(sock, {
      type: 'hello',
      version: 2,
      peer_id: agent.peerId,
      public_key: agent.publicKeyB64(),
      invite: token,
    })
    const challenge = await readFrame(sock)
    const message = handshakeMessage(token, challenge.nonce, agent.peerId, operator.peerId)
    writeFrame(sock, { type: 'hello.proof', signature: agent.sign(message).toString('base64') })
    const hello = await readFrame(sock)
    assert.equal(hello.type, 'hello.ok')
    writeFrame(sock, {
      id: '1',
      type: 'task.request',
      payload: { task: 'get_session_summary' },
      from: agent.peerId,
      to: operator.peerId,
    })
    const err = await readFrame(sock)
    assert.equal(err.type, 'error')
    assert.equal(err.payload.error, 'scope_denied')
    assert.equal(err.payload.required_scope, 'session.read')
    assert.deepEqual(err.payload.granted_scopes, ['tool.echo'])
  } finally {
    sock.destroy()
    await server.stop()
  }
})

test('TLS server returns scope_denied when client skips its own check', async () => {
  const operator = Identity.generate()
  const agent = Identity.generate()
  const server = new PeerServer(operator, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: true })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1', scopes: ['tool.echo'] })
    const sess = new PeerClient(agent, { encrypted: true }).session(token)
    await sess.open()
    try {
      writeFrame(sess._socket, {
        id: 'skip-client-scope',
        type: 'task.request',
        payload: { task: 'get_session_summary' },
        from: agent.peerId,
        to: operator.peerId,
      })
      const err = await readFrame(sess._socket)
      assert.equal(err.type, 'error')
      assert.equal(err.payload.error, 'scope_denied')
      assert.equal(err.payload.task, 'get_session_summary')
      assert.equal(err.payload.required_scope, 'session.read')
      assert.deepEqual(err.payload.granted_scopes, ['tool.echo'])
    } finally {
      await sess.close()
    }
  } finally {
    await server.stop()
  }
})
