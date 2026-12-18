import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Identity, InviteError, createInvite, verifyInvite } from '../src/identity.js'

test('generate and roundtrip', () => {
  const a = Identity.generate()
  const dir = mkdtempSync(join(tmpdir(), 'latch-'))
  const path = join(dir, 'identity.json')
  a.save(path)
  const b = Identity.load(path)
  assert.equal(a.peerId, b.peerId)
  assert.equal(a.peerId.length, 64)
})

test('invite ok and rejects', () => {
  const host = Identity.generate()
  const token = createInvite(host, { host: '127.0.0.1', port: 18792, scopes: ['session.read'] })
  const payload = verifyInvite(token, { requiredScope: 'session.read' })
  assert.equal(payload.peer_id, host.peerId)

  assert.throws(() => verifyInvite(token.slice(0, -4) + 'AAAA'), InviteError)

  const expired = createInvite(host, { host: '127.0.0.1', port: 18792, expires: Math.floor(Date.now() / 1000) - 10 })
  assert.throws(() => verifyInvite(expired), /token_expired/)

  assert.throws(() => verifyInvite(token, { requiredScope: 'file.write' }), /scope_not_granted:file.write/)
})
