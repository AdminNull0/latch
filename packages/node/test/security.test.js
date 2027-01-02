import test from 'node:test'
import assert from 'node:assert/strict'
import { Identity, InviteError, PeerClient, PeerServer, verifyInvite, readFrame, writeFrame } from '../src/index.js'
import { handshakeMessage } from '../src/security.js'
import net from 'node:net'
import { performance } from 'node:perf_hooks'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PolicyRunner, RevocationStore } from '../src/security.js'

test('bound subjects, revocation and TLS requirement', async () => {
  const operator = Identity.generate(), agent = Identity.generate(), other = Identity.generate()
  const server = new PeerServer(operator, { allowBearerInvites: true })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1', subjectPeerId: agent.peerId })
    await assert.rejects(() => new PeerClient(other).ask(token))
    assert.throws(() => new PeerClient(agent, { encrypted: false }).session(token), /tls_required/)
    assert.throws(() => new PeerClient(agent, { expectedPeerId: other.peerId }).session(token), /peer_mismatch/)
    const session = new PeerClient(agent).session(token)
    await session.open()
    try {
      assert.equal((await session.ask()).type, 'task.result')
      server.revoke(token)
      await assert.rejects(() => session.ask())
    } finally { await session.close() }
    await assert.rejects(() => new PeerClient(agent).ask(token))
    assert.throws(() => verifyInvite(token + '='), InviteError)
  } finally { await server.stop() }
})

test('invalid proof and unregistered tasks are denied', async () => {
  const operator = Identity.generate(), agent = Identity.generate(), attacker = Identity.generate()
  let calls = 0
  const server = new PeerServer(operator, { allowBearerInvites: true, encrypted: false, onTask: () => { calls++; return {} } })
  const [, port] = await server.start()
  const token = server.invite({ advertiseHost: '127.0.0.1' })
  const socket = net.connect({ host: '127.0.0.1', port })
  try {
    await new Promise((resolve, reject) => { socket.once('connect', resolve); socket.once('error', reject) })
    writeFrame(socket, { type: 'hello', version: 2, peer_id: agent.peerId, public_key: agent.publicKeyB64(), invite: token })
    const challenge = await readFrame(socket)
    const message = handshakeMessage(token, challenge.nonce, agent.peerId, operator.peerId)
    writeFrame(socket, { type: 'hello.proof', signature: attacker.sign(message).toString('base64') })
    await assert.rejects(() => readFrame(socket))
    const session = new PeerClient(agent, { encrypted: false }).session(token)
    await session.open()
    try {
      writeFrame(session._socket, { type: 'task.request', from: agent.peerId, to: operator.peerId,
        payload: { task: 'delete_account' } })
      assert.equal((await readFrame(session._socket)).payload.error, 'scope_denied')
      writeFrame(session._socket, { type: 'task.request', from: attacker.peerId, to: operator.peerId,
        payload: { task: 'get_session_summary' } })
      await assert.rejects(() => readFrame(session._socket))
    } finally { await session.close() }
    assert.equal(calls, 0)
  } finally { socket.destroy(); await server.stop() }
})

test('policy fails closed and identity rate limit applies across sessions', async () => {
  const operator = Identity.generate(), agent = Identity.generate()
  const server = new PeerServer(operator, { allowBearerInvites: true, requestsPerMinute: 2, authorize: () => { throw new Error('offline') } })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1' })
    const client = new PeerClient(agent)
    assert.equal((await client.ask(token)).payload.error, 'access_denied')
    assert.equal((await client.ask(token)).payload.error, 'access_denied')
    assert.equal((await client.ask(token)).payload.error, 'rate_limited')
  } finally { await server.stop() }
})

test('distributed policy receives authenticated context and fails closed', async () => {
  const operator = Identity.generate(), agent = Identity.generate()
  let allowed = true, context
  const server = new PeerServer(operator, { distributedPolicy: value => { context = value; return allowed } })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1', subjectPeerId: agent.peerId })
    const session = new PeerClient(agent).session(token)
    await session.open()
    try {
      assert.equal((await session.ask()).type, 'task.result')
      assert.equal(context.issuer, operator.peerId)
      assert.equal(context.subject, agent.peerId)
      assert.match(context.fingerprint, /^[0-9a-f]{64}$/)
      allowed = false
      assert.equal((await session.ask()).payload.error, 'access_denied')
    } finally { await session.close() }
  } finally { await server.stop() }
})

test('subject required by default and durable revocations', async () => {
  const server = new PeerServer(Identity.generate())
  await server.start()
  try {
    assert.throws(() => server.invite({ advertiseHost: '127.0.0.1' }), /subject_required/)
  } finally { await server.stop() }
  const dir = mkdtempSync(join(tmpdir(), 'latch-test-'))
  let first, second
  try {
    first = new RevocationStore(join(dir, 'revocations.db'))
    second = new RevocationStore(join(dir, 'revocations.db'))
    first.revoke('a'.repeat(64))
    assert.equal(second.contains('a'.repeat(64)), true)
    assert.equal(second.contains('b'.repeat(64)), false)
  } finally {
    first?.close()
    second?.close()
    rmSync(dir, { recursive: true, force: true })
  }
})

test('policy timeout denies and bounds outstanding work', async () => {
  const runner = new PolicyRunner(1, 20)
  let finish
  const pending = new Promise(resolve => { finish = resolve })
  assert.equal(await runner.permits(() => pending), false)
  assert.equal(await runner.permits(() => true), false)
  finish(true)
})

test('policy decisions past the deadline are denied even if the timer is delayed', async () => {
  const runner = new PolicyRunner(1, 10)
  const block = () => {
    const until = performance.now() + 50
    while (performance.now() < until) { /* simulate a blocking integration */ }
    return true
  }
  assert.equal(await runner.permits(block), false)
  assert.equal(await runner.permits(async () => block()), false)
  assert.equal(await runner.permits(() => true), true)
})

test('a late authorization cannot dispatch a task', async () => {
  const operator = Identity.generate(), agent = Identity.generate()
  let calls = 0
  const server = new PeerServer(operator, { policyTimeout: 10, authorize: () => {
    const until = performance.now() + 50
    while (performance.now() < until) { /* simulate a blocking integration */ }
    return true
  }, onTask: () => { calls++; return { payload: {} } } })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1', subjectPeerId: agent.peerId })
    const result = await new PeerClient(agent).ask(token)
    assert.equal(result.payload.error, 'access_denied')
    assert.equal(calls, 0)
  } finally { await server.stop() }
})

test('production profile requires TLS, authorization, durable revocation and a pinned peer', async () => {
  const operator = Identity.generate(), agent = Identity.generate()
  const dir = mkdtempSync(join(tmpdir(), 'latch-production-'))
  try {
    const config = { production: true, authorize: () => true, revocationDb: join(dir, 'revoked.db') }
    assert.throws(() => new PeerServer(operator, { production: true }), /production_requires/)
    for (const options of [{ encrypted: false }, { allowBearerInvites: true }, { authorize: null },
      { revocationDb: ':memory:' }, { revocationDb: '' }]) {
      assert.throws(() => new PeerServer(operator, { ...config, ...options }), /production_requires/)
    }
    for (const options of [{}, { expectedPeerId: 'invalid' }, { expectedPeerId: operator.peerId, encrypted: false }]) {
      assert.throws(() => new PeerClient(agent, { production: true, ...options }), /production_requires/)
    }
    const server = new PeerServer(operator, config)
    await server.start()
    try {
      const token = server.invite({ advertiseHost: '127.0.0.1', subjectPeerId: agent.peerId })
      const client = new PeerClient(agent, { production: true, expectedPeerId: operator.peerId })
      assert.equal((await client.ask(token)).type, 'task.result')
    } finally { await server.stop() }
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('registered task checks resource ownership', async () => {
  const operator = Identity.generate(), owner = Identity.generate(), other = Identity.generate()
  const taskScopes = { 'tool.read': 'resource.read' }
  const owners = new Map([['one', owner.peerId], ['two', other.peerId]])
  const server = new PeerServer(operator, { taskScopes,
    authorize: (peer, _task, args) => peer === owners.get(args.resource),
    onTask: msg => ({ payload: { resource: msg.payload.args.resource } }) })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1', scopes: ['resource.read'], subjectPeerId: owner.peerId })
    const client = new PeerClient(owner, { taskScopes })
    assert.equal((await client.ask(token, { task: 'tool.read', args: { resource: 'one' } })).type, 'task.result')
    assert.equal((await client.ask(token, { task: 'tool.read', args: { resource: 'two' } })).payload.error, 'access_denied')
  } finally { await server.stop() }
})

test('TLS rotation preserves open sessions and requires fresh pins', async () => {
  const operator = Identity.generate(), agent = Identity.generate()
  const server = new PeerServer(operator)
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1', subjectPeerId: agent.peerId })
    const client = new PeerClient(agent)
    const session = client.session(token)
    await session.open()
    try {
      server.rotateTls()
      assert.equal((await session.ask()).type, 'task.result')
      await assert.rejects(() => client.ask(token))
      const replacement = server.invite({ advertiseHost: '127.0.0.1', subjectPeerId: agent.peerId })
      assert.equal((await client.ask(replacement)).type, 'task.result')
    } finally { await session.close() }
  } finally { await server.stop() }
})
