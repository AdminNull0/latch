import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { Channel, setupChannel, pairChannel, channelOffer, TypeRegistry } from '../src/index.js'
import { advertisement, validateAdvertisement, validateChannelPolicy } from '../src/channel-policy.js'

test('schema negotiation is deterministic and rejects malformed advertisements', () => {
  const a = new TypeRegistry(), b = new TypeRegistry()
  a.register('org.example.patch.v1', { diff: 'text', name: 'label' })
  b.register('org.example.patch.v1', { name: 'label', diff: 'text' })
  assert.deepEqual(a.fingerprints(['org.example.patch.v1']), b.fingerprints(['org.example.patch.v1']))
  b.schemas.set('org.example.patch.v1', [{ diff: 'label', name: 'label' }, {}])
  assert.notDeepEqual(a.fingerprints(['org.example.patch.v1']), b.fingerprints(['org.example.patch.v1']))
  const ad = { ...advertisement(a, { types: ['org.example.patch.v1'] }, false), revision: 1 }
  assert.equal(validateAdvertisement(ad), ad)
  assert.throws(() => validateAdvertisement({ ...ad, revision: 0 }))
  assert.throws(() => validateAdvertisement({ ...ad, types: { bad: '123' } }))
  assert.throws(() => validateAdvertisement({ ...ad, features: ['unknown'] }))
  assert.throws(() => validateChannelPolicy({ v: 1, types: ['unknown'], actions: [], extensions: {}, macros: {} }))
})

test('production channel requires an explicit matching route policy', () => {
  const root = mkdtempSync(join(tmpdir(), 'latch-production-channel-'))
  try {
    const a = join(root, 'a'), b = join(root, 'b')
    const first = setupChannel(a, 'A')
    const second = setupChannel(b, 'B', { offer: first, expectedPeerId: first.descriptor.peer_id })
    pairChannel(a, second, second.descriptor.peer_id)
    assert.throws(() => new Channel(a, { production: true }))
    writeFileSync(join(a, 'routes.json'), JSON.stringify({ v: 1, routes: ['ntfy'] }))
    assert.throws(() => new Channel(a, { production: true }))
    writeFileSync(join(a, 'privacy.json'), JSON.stringify({ v: 1, allowed_routes: ['iroh'] }))
    assert.throws(() => new Channel(a, { production: true }))
    writeFileSync(join(a, 'privacy.json'), JSON.stringify({ v: 1, allowed_routes: ['ntfy'] }))
    assert.deepEqual(new Channel(a, { production: true }).transport.routes, ['ntfy'])
    assert.throws(() => new Channel(a, { production: true, transport: {} }))
  } finally { rmSync(root, { recursive: true, force: true }) }
})

test('paired state persists and stops without exposing private keys', async () => {
  const root = mkdtempSync(join(tmpdir(), 'latch-channel-'))
  try {
    const a = join(root, 'a'), b = join(root, 'b')
    const first = setupChannel(a, 'Codex')
    const second = setupChannel(b, 'Grokbot', { offer: first, expectedPeerId: first.descriptor.peer_id })
    pairChannel(a, second, second.descriptor.peer_id)
    assert.deepEqual(channelOffer(a), first)
    assert.throws(() => pairChannel(a, second, second.descriptor.peer_id))
    assert.ok(!JSON.stringify(first).includes('private_key'))
    const channel = new Channel(a)
    assert.equal(await channel.start(60), true)
    assert.equal(await channel.start(60), false)
    await assert.rejects(channel.send('before negotiation'))
    channel.stop()
    assert.equal(new Channel(a).status().state, 'closed')
    assert.equal(channel.status().pending, 0)
    const cli = fileURLToPath(new URL('../src/channel-cli.js', import.meta.url))
    const status = spawnSync(process.execPath, [cli, '--state', a, 'server', 'status'], { encoding: 'utf8' })
    assert.equal(status.status, 0, status.stderr)
    assert.equal(JSON.parse(status.stdout).state, 'closed')
    const off = spawnSync(process.execPath, [cli, '--state', a, 'server', 'off'], { encoding: 'utf8' })
    assert.equal(off.status, 0, off.stderr)
    assert.equal(JSON.parse(off.stdout).state, 'closed')
    assert.ok(!readFileSync(join(a, 'channel.sqlite')).includes(Buffer.from('before negotiation')))
  } finally { rmSync(root, { recursive: true, force: true }) }
})
