import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import {
  Identity, createMailDescriptor, TypeRegistry, typedMessage, parseCommand, expandMacro,
  authorizeCommandMessage, sealCommandMessage, openCommandMessage, sealChannelControl, openChannelPacket,
  CommandClient, NtfyTransport,
} from '../src/index.js'

test('typed messages, controls and receipts use pinned encrypted envelopes', async () => {
  const a = Identity.generate(), b = Identity.generate()
  const ak = generateKeyPairSync('x25519').privateKey, bk = generateKeyPairSync('x25519').privateKey
  const ad = createMailDescriptor(a, ak), bd = createMailDescriptor(b, bk), session = randomUUID()
  const value = typedMessage('latch.context.v1', { label: 'review', text: 'café' })
  const envelope = await sealCommandMessage(a, bd, b.peerId, session, 'Codex', value)
  assert.deepEqual((await openCommandMessage(envelope, ad, b, bk, session)).body, value)
  await assert.rejects(openCommandMessage(envelope, ad, b, bk, randomUUID()))
  const ack = await sealChannelControl(b, ad, a.peerId, session, 'Grokbot', 'ack', envelope.id)
  assert.equal((await openChannelPacket(ack, bd, a, ak, session)).reply, envelope.id)
  await assert.rejects(sealChannelControl(b, ad, a.peerId, session, 'Grokbot', 'ack', 'invalid'))
  const registry = new TypeRegistry()
  const advertisement = { features: ['latch.commands.v2'], types: registry.fingerprints(['latch.message.v1']), revision: 1 }
  const open = await sealChannelControl(b, ad, a.peerId, session, 'Grokbot', 'open', null, advertisement)
  assert.deepEqual((await openChannelPacket(open, bd, a, ak, session)).body, advertisement)
  await assert.rejects(sealChannelControl(b, ad, a.peerId, session, 'Grokbot', 'open'))
  const client = new CommandClient({ transport: new NtfyTransport(), topic: 'test', identity: a,
    box: ak, peer: bd, peerId: b.peerId, session, label: 'Codex', allowedTypes: ['latch.secret_ref.v1'] })
  await assert.rejects(client.sendSecretRef('vault-ref:test'))
})

test('commands, extension schemas and macro permissions fail closed', () => {
  assert.equal(parseCommand('/task review.python {"source":"x = -1"}').action, 'review.python')
  assert.throws(() => parseCommand('/task review.python {"x":1,"x":2}'))
  assert.throws(() => parseCommand('/task review.python {"x":1.5}'))
  assert.throws(() => parseCommand('/unknown hi'))
  const registry = new TypeRegistry()
  registry.register('org.example.patch.v1', { diff: 'text' })
  assert.equal(registry.validate({ type: 'org.example.patch.v1', body: { diff: 'x' } }).body.diff, 'x')
  assert.throws(() => registry.validate({ type: 'org.example.patch.v1', body: { diff: 'x', run: true } }))
  const secret = typedMessage('latch.secret_ref.v1', { reference: 'vault-ref:token' })
  assert.throws(() => authorizeCommandMessage(secret, ['latch.secret_ref.v1']))
  assert.equal(authorizeCommandMessage(secret, ['latch.secret_ref.v1'], { allowSensitive: true }), secret)
  const macros = { review: { parameters: { source: 'text' }, steps: [{
    command: 'task', arguments: { action: 'review.python', arguments: { source: '$' + '{source}' } },
  }] } }
  assert.equal(expandMacro('review', { source: 'x = 1' }, macros)[0].arguments.source, 'x = 1')
  assert.throws(() => expandMacro('review', { source: 'x', extra: true }, macros))
})
