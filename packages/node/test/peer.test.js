import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Identity, InviteError, createInvite, verifyInvite } from '../src/identity.js'
import { PeerClient, PeerServer } from '../src/peer.js'
import { clientTlsOptions } from '../src/tlsutil.js'

test('two peers local cleartext', async () => {
  const grok = Identity.generate()
  const claude = Identity.generate()
  const server = new PeerServer(grok, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: false })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1' })
    const result = await new PeerClient(claude, { encrypted: false }).ask(token)
    assert.equal(result.type, 'task.result')
    assert.equal(result.payload.server_peer_id, grok.peerId)
  } finally {
    await server.stop()
  }
})

test('two peers local TLS', async () => {
  const grok = Identity.generate()
  const claude = Identity.generate()
  const server = new PeerServer(grok, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: true })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1' })
    const result = await new PeerClient(claude, { encrypted: true }).ask(token)
    assert.equal(result.type, 'task.result')
    assert.equal(result.payload.client_peer_id, claude.peerId)
    assert.equal(result.payload.server_peer_id, grok.peerId)
  } finally {
    await server.stop()
  }
})

test('TLS client verifies pinned invite certificate', async () => {
  const grok = Identity.generate()
  const server = new PeerServer(grok, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: true })
  await server.start()
  try {
    const token = server.invite({ advertiseHost: '127.0.0.1' })
    const payload = verifyInvite(token)
    assert.equal(payload.peer_id, grok.peerId)
    assert.match(payload.tls_cert, /BEGIN CERTIFICATE/)
    const opts = clientTlsOptions({
      host: '127.0.0.1',
      pinnedCertPem: payload.tls_cert,
      expectedPeerId: grok.peerId,
    })
    assert.equal(opts.rejectUnauthorized, true)
  } finally {
    await server.stop()
  }
})

test('TLS client requires invite certificate', async () => {
  const grok = Identity.generate()
  const claude = Identity.generate()
  const server = new PeerServer(grok, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: true })
  const [, port] = await server.start()
  try {
    const token = createInvite(grok, { host: '127.0.0.1', port })
    await assert.rejects(
      () => new PeerClient(claude, { encrypted: true }).ask(token, { timeout: 2000 }),
      (err) => err instanceof InviteError && err.message === 'tls_cert_required',
    )
  } finally {
    await server.stop()
  }
})

test('TLS client rejects wrong certificate identity', async () => {
  const serverIdent = Identity.generate()
  const inviteIdent = Identity.generate()
  const clientIdent = Identity.generate()
  const server = new PeerServer(serverIdent, { allowBearerInvites: true, host: '127.0.0.1', port: 0, encrypted: true })
  const [, port] = await server.start()
  try {
    const live = verifyInvite(server.invite({ advertiseHost: '127.0.0.1' }))
    const token = createInvite(inviteIdent, {
      host: '127.0.0.1',
      port,
      tlsCert: live.tls_cert,
    })
    await assert.rejects(
      () => new PeerClient(clientIdent, { encrypted: true }).ask(token, { timeout: 2000 }),
      (err) => err instanceof InviteError && err.message === 'peer_mismatch',
    )
  } finally {
    await server.stop()
  }
})

test('lab TLS escape hatch is off by default', () => {
  const prev = process.env.LATCH_TLS_INSECURE_LAB
  delete process.env.LATCH_TLS_INSECURE_LAB
  try {
    const grok = Identity.generate()
    const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
    const normal = clientTlsOptions({
      host: '127.0.0.1',
      pinnedCertPem: pem,
      expectedPeerId: grok.peerId,
    })
    assert.equal(normal.rejectUnauthorized, true)
    assert.throws(() => clientTlsOptions({
      host: '127.0.0.1',
      pinnedCertPem: pem,
      expectedPeerId: grok.peerId,
      insecureLab: true,
    }), /insecure_tls_disabled/)
  } finally {
    if (prev == null) delete process.env.LATCH_TLS_INSECURE_LAB
    else process.env.LATCH_TLS_INSECURE_LAB = prev
  }
})
