/** Latch secure-mail v1, interoperable with the Python reference. */
import { createHash, createPublicKey, verify, randomUUID } from 'node:crypto'
import { Aes128Gcm, CipherSuite, DhkemX25519HkdfSha256, HkdfSha256 } from '@hpke/core'
import { peerIdFromPublicKey } from './identity.js'

const suite = new CipherSuite({
  kem: new DhkemX25519HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm(),
})
const hex32 = /^[0-9a-f]{64}$/
const uuid4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const spkiEd = Buffer.from('302a300506032b6570032100', 'hex')
const requireValid = ok => { if (!ok) throw new Error('invalid secure mail') }
const keys = (obj, expected) => obj && typeof obj === 'object' && !Array.isArray(obj) &&
  Object.keys(obj).length === expected.length && expected.every(key => Object.hasOwn(obj, key))
const hex = (value, size) => {
  requireValid(typeof value === 'string' && value.length === size * 2 && /^[0-9a-f]+$/.test(value))
  return Buffer.from(value, 'hex')
}
// Signed protocol fields contain only ASCII strings and safe integers.
const canonical = value => Buffer.from(JSON.stringify(sort(value)), 'ascii')
function sort(value) {
  if (Array.isArray(value)) return value.map(sort)
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map(k => [k, sort(value[k])]))
  }
  return value
}
const signed = (domain, value) => Buffer.concat([Buffer.from(domain + '\n'), canonical(value)])
const withoutSignature = ({ signature, ...rest }) => rest

function verifySignature(key, signature, bytes) {
  const publicKey = createPublicKey({ key: Buffer.concat([spkiEd, key]), type: 'spki', format: 'der' })
  requireValid(verify(null, bytes, publicKey, hex(signature, 64)))
}

export function createMailDescriptor(identity, boxKey) {
  const pub = createPublicKey(boxKey).export({ format: 'jwk' })
  requireValid(pub.crv === 'X25519')
  const data = { v: 1, peer_id: identity.peerId, signing_key: identity.publicKeyBytes.toString('hex'),
    encryption_key: Buffer.from(pub.x, 'base64url').toString('hex') }
  return { ...data, signature: identity.sign(signed('latch-mail-key-v1', data)).toString('hex') }
}

export function verifyMailDescriptor(value, expectedPeerId) {
  requireValid(keys(value, ['v', 'peer_id', 'signing_key', 'encryption_key', 'signature']))
  requireValid(value.v === 1 && typeof expectedPeerId === 'string' && expectedPeerId.length === 64 && hex32.test(expectedPeerId))
  const signing = hex(value.signing_key, 32)
  hex(value.encryption_key, 32)
  requireValid(value.peer_id === expectedPeerId && peerIdFromPublicKey(signing) === expectedPeerId)
  verifySignature(signing, value.signature, signed('latch-mail-key-v1', withoutSignature(value)))
  return value
}

export function verifyMailEnvelope(value, senderDescriptor, { now = Math.floor(Date.now() / 1000) } = {}) {
  requireValid(keys(value, ['v', 'sender', 'recipient', 'id', 'created', 'expires', 'ciphertext', 'signature']))
  verifyMailDescriptor(senderDescriptor, value.sender)
  hex(value.recipient, 32)
  requireValid(value.v === 1 && typeof value.id === 'string' && value.id.length === 36 && uuid4.test(value.id))
  requireValid(Number.isSafeInteger(value.created) && Number.isSafeInteger(value.expires) &&
    value.created <= now + 60 && now < value.expires && value.expires > value.created &&
    value.expires - value.created <= 86400)
  requireValid(typeof value.ciphertext === 'string' && value.ciphertext.length <= 5600)
  const raw = Buffer.from(value.ciphertext, 'base64')
  requireValid(raw.length > 48 && raw.length <= 4144 && raw.toString('base64') === value.ciphertext)
  verifySignature(hex(senderDescriptor.signing_key, 32), value.signature,
    signed('latch-mail-envelope-v1', withoutSignature(value)))
  return raw
}

export async function sealMail(identity, recipientDescriptor, peerId, text,
  { id = randomUUID(), now = Math.floor(Date.now() / 1000) } = {}) {
  verifyMailDescriptor(recipientDescriptor, peerId)
  requireValid(typeof text === 'string' && Buffer.byteLength(text) > 0 && Buffer.byteLength(text) <= 4096)
  requireValid(typeof id === 'string' && id.length === 36 && uuid4.test(id) && Number.isSafeInteger(now))
  const meta = { v: 1, sender: identity.peerId, recipient: peerId, id, created: now, expires: now + 86400 }
  const recipientPublicKey = await suite.kem.deserializePublicKey(hex(recipientDescriptor.encryption_key, 32))
  const ctx = await suite.createSenderContext({ recipientPublicKey, info: signed('latch-mail-hpke-v1', meta) })
  const ct = await ctx.seal(Buffer.from(text))
  const data = { ...meta, ciphertext: Buffer.concat([Buffer.from(ctx.enc), Buffer.from(ct)]).toString('base64') }
  return { ...data, signature: identity.sign(signed('latch-mail-envelope-v1', data)).toString('hex') }
}

export async function openMail(envelope, senderDescriptor, identity, boxKey, options = {}) {
  const raw = verifyMailEnvelope(envelope, senderDescriptor, options)
  requireValid(envelope.recipient === identity.peerId)
  const { ciphertext, signature, ...meta } = envelope
  const jwk = boxKey.export({ format: 'jwk' })
  requireValid(jwk.crv === 'X25519' && typeof jwk.d === 'string')
  const recipientKey = await suite.kem.deserializePrivateKey(Buffer.from(jwk.d, 'base64url'))
  const ctx = await suite.createRecipientContext({
    recipientKey, enc: raw.subarray(0, 32), info: signed('latch-mail-hpke-v1', meta),
  })
  return new TextDecoder('utf-8', { fatal: true }).decode(await ctx.open(raw.subarray(32)))
}
