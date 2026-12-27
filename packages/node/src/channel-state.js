/** Create and pair private channel state using the Python-compatible format. */
import { createPrivateKey, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto'
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, renameSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { Identity } from './identity.js'
import { createMailDescriptor, verifyMailDescriptor } from './secure-mail.js'
import { NtfyTransport } from './ntfy.js'

const read = path => JSON.parse(readFileSync(path, 'utf8'))
const valid = ok => { if (!ok) throw new Error('invalid channel state') }
const uuid = x => typeof x === 'string' && x.length === 36 &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(x)
const writeNew = (path, data) => writeFileSync(path, JSON.stringify(data) + '\n', { flag: 'wx', mode: 0o600 })
function configWrite(root, data) {
  const temp = join(root, 'channel.tmp-' + randomBytes(8).toString('hex'))
  writeNew(temp, data)
  renameSync(temp, join(root, 'channel.json'))
}
function checkOffer(offer, expected, transport) {
  valid(offer && Object.keys(offer).length === 5 && offer.v === 1 && uuid(offer.session) &&
    typeof offer.label === 'string' && Buffer.byteLength(offer.label) >= 1 && Buffer.byteLength(offer.label) <= 80)
  transport.url(offer.topic)
  verifyMailDescriptor(offer.descriptor, expected)
}
export function channelOffer(directory) {
  const root = resolve(directory), config = read(join(root, 'channel.json'))
  const identity = Identity.load(join(root, 'identity.json'))
  const box = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'),
    Buffer.from(read(join(root, 'box.json')).private_key, 'hex')]), format: 'der', type: 'pkcs8' })
  return { v: 1, session: config.session, topic: config.topic, label: config.label,
    descriptor: createMailDescriptor(identity, box) }
}
export function setupChannel(directory, label, { offer = null, expectedPeerId = null } = {}) {
  valid(typeof label === 'string' && Buffer.byteLength(label) >= 1 && Buffer.byteLength(label) <= 80)
  if (offer) checkOffer(offer, expectedPeerId, new NtfyTransport())
  const root = resolve(directory)
  mkdirSync(root, { recursive: true, mode: 0o700 })
  const stat = lstatSync(root)
  valid(stat.isDirectory() && (process.platform === 'win32' || !(stat.mode & 0o077)) && readdirSync(root).length === 0)
  const identity = Identity.generate(), box = generateKeyPairSync('x25519').privateKey
  identity.save(join(root, 'identity.json'))
  writeNew(join(root, 'box.json'), { private_key: Buffer.from(box.export({ format: 'jwk' }).d, 'base64url').toString('hex') })
  writeNew(join(root, 'channel.json'), { v: 1, label, session: offer?.session ?? randomUUID(),
    topic: offer?.topic ?? 'latch-' + randomBytes(24).toString('hex'), peer_id: offer ? expectedPeerId : null })
  if (offer) writeNew(join(root, 'peer.json'), offer.descriptor)
  return channelOffer(root)
}
export function pairChannel(directory, offer, expectedPeerId) {
  const root = resolve(directory), config = read(join(root, 'channel.json'))
  checkOffer(offer, expectedPeerId, new NtfyTransport())
  valid(config.peer_id === null && config.session === offer.session && config.topic === offer.topic &&
    !existsSync(join(root, 'peer.json')) && channelOffer(root).descriptor.peer_id !== expectedPeerId)
  writeNew(join(root, 'peer.json'), offer.descriptor)
  config.peer_id = expectedPeerId
  configWrite(root, config)
}
export function labelChannel(directory, label) {
  valid(typeof label === 'string' && Buffer.byteLength(label) >= 1 && Buffer.byteLength(label) <= 80)
  const root = resolve(directory), config = read(join(root, 'channel.json'))
  config.label = label
  configWrite(root, config)
  return { label }
}
