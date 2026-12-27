import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Identity, createMailDescriptor, NtfyTransport, TaskStore, TaskRuntime, TrustStore, TaskFailure } from '../src/index.js'

test('durable Node task, signed receipt and revoked peer', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'latch-runtime-'))
  try {
    const a = Identity.generate(), b = Identity.generate()
    const ka = generateKeyPairSync('x25519').privateKey, kb = generateKeyPairSync('x25519').privateKey
    const da = createMailDescriptor(a, ka), db = createMailDescriptor(b, kb)
    const sa = new TaskStore(join(dir, 'a.sqlite'), a.peerId), sb = new TaskStore(join(dir, 'b.sqlite'), b.peerId)
    const ta = new TrustStore(sa), tb = new TrustStore(sb)
    const fp = ta.approve(db, b.peerId)
    tb.approve(da, a.peerId)
    const transport = new NtfyTransport()
    let ra = new TaskRuntime(sa, transport, 'test', a, ka, ta, {}, {})
    const rb = new TaskRuntime(sb, transport, 'test', b, kb, tb, { [a.peerId]: ['tool.double'] }, {
      'tool.double': ({ n }) => {
        if (!Number.isSafeInteger(n)) throw new TaskFailure('invalid_arguments')
        return { value: n * 2 }
      },
    })
    const wire = (store, kind) => store.withDb(d => JSON.parse(d.prepare(
      'SELECT envelope FROM latch_task_wire WHERE kind=? ORDER BY rowid DESC LIMIT 1').get(kind).envelope))
    const id = await ra.submit(b.peerId, 'tool.double', { n: 3 })
    const req = wire(sa, 'request')
    assert.equal(await rb.accept('one', req), 'executed')
    assert.equal(await rb.accept('two', req), 'duplicate')
    assert.equal(await ra.accept('three', wire(sb, 'result')), 'result')
    assert.equal((await sa.status(id, a, ka)).result.result.value, 6)
    const rotated = generateKeyPairSync('x25519').privateKey
    sa.rotateLocalKey(a, ka, rotated)
    assert.equal((await sa.status(id, a, rotated)).result.result.value, 6)
    await assert.rejects(ra.submit(b.peerId, 'tool.double', { n: 1 }))
    assert.throws(() => sa.rotateLocalKey(a, rotated, ka))
    const third = generateKeyPairSync('x25519').privateKey
    sa.rotateLocalKey(a, rotated, third)
    ra = new TaskRuntime(sa, transport, 'test', a, third, ta, {}, {})
    assert.equal(await rb.accept('four', wire(sa, 'receipt')), 'receipt')
    assert.equal(sb.deliveries().find(x => x.kind === 'result').state, 'done')
    const pending = await ra.submit(b.peerId, 'tool.double', { n: 2 })
    ta.revoke(b.peerId, fp)
    assert.equal((await sa.status(pending, a, third)).state, 'blocked')
    await assert.rejects(ra.submit(b.peerId, 'tool.double', { n: 1 }))
    assert.throws(() => ta.approve(db, b.peerId))
  } finally { rmSync(dir, { recursive: true, force: true }) }
})

test('cancellation is scoped to the authenticated sender', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'latch-cancel-'))
  try {
    const a = Identity.generate(), b = Identity.generate()
    const ak = generateKeyPairSync('x25519').privateKey, bk = generateKeyPairSync('x25519').privateKey
    const ad = createMailDescriptor(a, ak), bd = createMailDescriptor(b, bk)
    const sa = new TaskStore(join(dir, 'a.sqlite'), a.peerId), sb = new TaskStore(join(dir, 'b.sqlite'), b.peerId)
    const transport = new NtfyTransport()
    const ra = new TaskRuntime(sa, transport, 'test', a, ak, { [b.peerId]: bd }, {}, {})
    let calls = 0
    const rb = new TaskRuntime(sb, transport, 'test', b, bk, { [a.peerId]: ad },
      { [a.peerId]: ['tool.echo', 'task.cancel'] }, { 'tool.echo': args => { calls++; return args } })
    const id = await ra.submit(b.peerId, 'tool.echo', { text: 'hello' })
    assert.throws(() => ra.cancelIncoming(b.peerId, id))
    assert.equal(rb.cancelIncoming(a.peerId, id), 'cancelled')
    const request = sa.withDb(db => JSON.parse(db.prepare("SELECT envelope FROM latch_task_wire WHERE kind='request'").get().envelope))
    assert.equal(await rb.accept('cancelled', request), 'executed')
    assert.equal(calls, 0)
    const result = sb.withDb(db => JSON.parse(db.prepare("SELECT envelope FROM latch_task_wire WHERE kind='result'").get().envelope))
    await ra.accept('result', result)
    assert.deepEqual((await sa.status(id, a, ak)).result.result, { code: 'conflict' })
    assert.equal(rb.cancelIncoming(a.peerId, id), 'completed')
  } finally { rmSync(dir, { recursive: true, force: true }) }
})
