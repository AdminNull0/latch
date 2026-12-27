/** Strict, data-only collaboration commands and locally registered types. */
import { sealMail, openMail, createMailDescriptor, verifyMailDescriptor } from './secure-mail.js'
import { createHash } from 'node:crypto'
import { validateAdvertisement } from './channel-negotiation.js'

const namePattern = /^[a-z][a-z0-9_.-]{0,63}$/
const refPattern = /^[a-zA-Z0-9][a-zA-Z0-9_.:/-]{0,127}$/
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const types = new Set(['text', 'label', 'ref', 'hash', 'size', 'uuid', 'percent', 'strings', 'string', 'integer', 'boolean'])
const builtins = {
  'latch.message.v1': [{ text: 'text' }, {}],
  'latch.context.v1': [{ label: 'label', text: 'text' }, { revision: 'label' }],
  'latch.secret_ref.v1': [{ reference: 'ref' }, { purpose: 'label' }],
  'latch.review.v1': [{ label: 'label', findings: 'strings' }, {}],
  'latch.artifact_ref.v1': [{ name: 'label', sha256: 'hash', size: 'size' }, {}],
  'latch.progress.v1': [{ task_id: 'uuid', percent: 'percent', summary: 'label' }, {}],
  'latch.cancel.v1': [{ task_id: 'uuid' }, {}],
}
const valid = condition => { if (!condition) throw new Error('invalid command data') }
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x) &&
  [Object.prototype, null].includes(Object.getPrototypeOf(x))
const matches = (pattern, x) => typeof x === 'string' && pattern.exec(x)?.[0] === x
function check(value, kind) {
  if (['text', 'label', 'string'].includes(kind))
    return typeof value === 'string' && value.isWellFormed() && Buffer.byteLength(value) >= 1 &&
      Buffer.byteLength(value) <= ({ text: 2000, label: 80, string: 512 })[kind]
  if (kind === 'ref') return matches(refPattern, value)
  if (kind === 'hash') return typeof value === 'string' && value.length === 64 && matches(/^[0-9a-f]+$/, value)
  if (kind === 'uuid') return typeof value === 'string' && value.length === 36 && matches(uuidPattern, value)
  if (kind === 'strings') return Array.isArray(value) && value.length <= 30 && value.every(x => check(x, 'label'))
  if (['size', 'integer', 'percent'].includes(kind))
    return Number.isSafeInteger(value) && value >= 0 && (kind !== 'percent' || value <= 100)
  return kind === 'boolean' && typeof value === 'boolean'
}
function asciiSize(value) {
  return JSON.stringify(value).replace(/[\u007f-\uffff]/g,
    c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0')).length
}
export class TypeRegistry {
  constructor() { this.schemas = new Map(Object.entries(builtins)) }
  register(name, required, optional = {}) {
    valid(matches(namePattern, name) && !name.startsWith('latch.') && name.endsWith('.v1') &&
      !this.schemas.has(name) && object(required) && object(optional))
    const keys = [...Object.keys(required), ...Object.keys(optional)]
    valid(keys.length <= 16 && new Set(keys).size === keys.length && keys.every(k =>
      matches(namePattern, k) && types.has(({ ...required, ...optional })[k])))
    this.schemas.set(name, [{ ...required }, { ...optional }])
  }
  validate(value) {
    valid(object(value) && Object.keys(value).length === 2 && Object.hasOwn(value, 'type') && Object.hasOwn(value, 'body'))
    const schema = this.schemas.get(value.type)
    valid(schema && object(value.body))
    const [required, optional] = schema
    const fields = { ...required, ...optional }
    valid(Object.keys(required).every(k => Object.hasOwn(value.body, k)) &&
      Object.keys(value.body).every(k => Object.hasOwn(fields, k) && check(value.body[k], fields[k])) &&
      asciiSize(value) <= 3000)
    return value
  }
  fingerprints(names) {
    const sorted = x => Array.isArray(x) ? x.map(sorted) : object(x)
      ? Object.fromEntries(Object.keys(x).sort().map(k => [k, sorted(x[k])])) : x
    return Object.fromEntries([...new Set(names)].sort().map(type => {
      const schema = this.schemas.get(type)
      valid(schema)
      const [required, optional] = schema
      const digest = createHash('sha256').update(JSON.stringify(sorted({ type, required, optional })), 'ascii').digest('hex')
      return [type, digest]
    }))
  }
}
export const commandTypes = new TypeRegistry()
export const typedMessage = (type, body, registry = commandTypes) => registry.validate({ type, body })

// JSON.parse silently accepts duplicate keys. Check each object before parsing it.
export function parseCommandJson(input) {
  let pos = 0
  const ws = () => { while (/\s/.test(input[pos] ?? '') && pos < input.length) pos++ }
  const string = () => {
    const start = pos++
    while (pos < input.length) {
      const c = input[pos++]
      if (c === '\\') pos++
      else if (c === '"') return JSON.parse(input.slice(start, pos))
    }
    throw new Error('invalid JSON')
  }
  const value = (depth = 0) => {
    valid(depth <= 12); ws()
    if (input[pos] === '"') { string(); return }
    if (input[pos] === '{' || input[pos] === '[') {
      const obj = input[pos++] === '{', end = obj ? '}' : ']', keys = new Set()
      ws(); if (input[pos] === end) { pos++; return }
      while (true) {
        if (obj) {
          valid(input[pos] === '"'); const key = string(); valid(!keys.has(key)); keys.add(key)
          ws(); valid(input[pos++] === ':')
        }
        value(depth + 1); ws()
        if (input[pos] === end) { pos++; return }
        valid(input[pos++] === ','); ws()
      }
    }
    const match = /^(?:true|false|null|-?(?:0|[1-9][0-9]*))(?=\s|,|}|\])/.exec(input.slice(pos))
    valid(match); pos += match[0].length
  }
  value(); ws(); valid(pos === input.length)
  const parsed = JSON.parse(input)
  validateData(parsed)
  return parsed
}
function validateData(value, depth = 0) {
  valid(depth <= 12)
  const x = value
  if (typeof x === 'number') valid(Number.isSafeInteger(x))
  else if (typeof x === 'string') valid(x.isWellFormed())
  else if (Array.isArray(x)) x.forEach(v => validateData(v, depth + 1))
  else if (object(x)) Object.values(x).forEach(v => validateData(v, depth + 1))
  else valid(x === null || typeof x === 'boolean')
}
export function parseCommand(input) {
  valid(typeof input === 'string' && input.isWellFormed() && Buffer.byteLength(input) > 0 && Buffer.byteLength(input) <= 8192)
  const send = (type, body) => ({ op: 'send', value: typedMessage(type, body) })
  if (!input.startsWith('/')) return send('latch.message.v1', { text: input })
  const index = input.indexOf(' '), head = index < 0 ? input : input.slice(0, index)
  const rest = index < 0 ? '' : input.slice(index + 1).replace(/^ +/, '')
  const split = rest.indexOf(' ')
  if (head === '/msg') return send('latch.message.v1', { text: rest })
  if (head === '/context') {
    valid(split >= 0)
    return send('latch.context.v1', { label: rest.slice(0, split), text: rest.slice(split + 1) })
  }
  if (head === '/secret') return send('latch.secret_ref.v1', { reference: rest })
  if (head === '/type') {
    valid(split >= 0 && matches(namePattern, rest.slice(0, split)))
    const body = parseCommandJson(rest.slice(split + 1))
    valid(object(body))
    return { op: 'send_type', value: { type: rest.slice(0, split), body } }
  }
  if (head === '/task') {
    valid(split >= 0 && matches(namePattern, rest.slice(0, split)))
    const args = parseCommandJson(rest.slice(split + 1))
    valid(object(args) && asciiSize(args) <= 4096)
    return { op: 'task', action: rest.slice(0, split), arguments: args }
  }
  if (['/open', '/close', '/inbox', '/status', '/help'].includes(head) && !rest) return { op: head.slice(1) }
  if (head === '/server' && ['on', 'off', 'status'].includes(rest)) return { op: 'server.' + rest }
  if (head === '/label' && check(rest, 'label')) return { op: 'label', value: rest }
  if (['/result', '/ack'].includes(head) && check(rest, 'uuid')) return { op: head.slice(1), id: rest }
  if (head === '/macro' && matches(namePattern, rest)) return { op: 'macro', name: rest }
  throw new Error('unknown command or invalid arguments')
}
export function expandMacro(name, parameters, macros, registry = commandTypes) {
  valid(object(macros) && Object.hasOwn(macros, name) && object(parameters))
  const spec = macros[name]
  valid(object(spec) && Object.keys(spec).length === 2 && object(spec.parameters) &&
    Object.keys(spec.parameters).length === Object.keys(parameters).length &&
    Object.entries(spec.parameters).every(([k, type]) => Object.hasOwn(parameters, k) && check(parameters[k], type)) &&
    Array.isArray(spec.steps) && spec.steps.length >= 1 && spec.steps.length <= 8)
  const sub = (x, depth = 0) => {
    valid(depth <= 12)
    if (typeof x === 'string' && x.startsWith('$' + '{') && x.endsWith('}')) {
      const key = x.slice(2, -1); valid(Object.hasOwn(parameters, key)); return parameters[key]
    }
    if (Array.isArray(x)) return x.map(v => sub(v, depth + 1))
    if (object(x)) return Object.fromEntries(Object.entries(x).map(([k, v]) => [k, sub(v, depth + 1)]))
    return x
  }
  return spec.steps.map(s => {
    const step = sub(s)
    valid(object(step) && Object.keys(step).length === 2 && Object.hasOwn(step, 'arguments'))
    if (step.command === 'send') return { op: 'send', value: registry.validate(step.arguments) }
    const a = step.arguments
    validateData(a)
    valid(step.command === 'task' && object(a) && Object.keys(a).length === 2 &&
      matches(namePattern, a.action) && object(a.arguments) && asciiSize(a.arguments) <= 4096)
    return { op: 'task', ...a }
  })
}
export async function sealCommandMessage(identity, peer, peerId, session, label, value, registry = commandTypes) {
  registry.validate(value)
  valid(check(session, 'uuid') && check(label, 'label'))
  const packet = { v: 1, session, kind: 'typed', label, body: value, reply: null }
  const envelope = await sealMail(identity, peer, peerId, JSON.stringify(packet))
  valid(Buffer.byteLength(JSON.stringify(envelope)) <= 4096)
  return envelope
}
export async function openCommandMessage(envelope, peer, identity, box, session, registry = commandTypes) {
  const packet = await openChannelPacket(envelope, peer, identity, box, session, registry)
  valid(packet.kind === 'typed')
  registry.validate(packet.body)
  return packet
}

/** Seal a channel control packet for a pinned peer. Persist before publishing. */
export async function sealChannelControl(identity, peer, peerId, session, label, kind, reply = null, advertisement = null) {
  valid(check(session, 'uuid') && check(label, 'label') && ['open', 'close', 'ack'].includes(kind))
  valid(kind === 'ack' ? check(reply, 'uuid') : kind === 'open' ? reply === null || check(reply, 'uuid') : reply === null)
  const body = kind === 'open' ? validateAdvertisement(advertisement) : null
  const packet = { v: 1, session, kind, label, body, reply }
  return sealMail(identity, peer, peerId, JSON.stringify(packet))
}

/** Open a channel packet after pinning the sender. Receipts still require correlation. */
export async function openChannelPacket(envelope, peer, identity, box, session, registry = commandTypes) {
  const packet = parseCommandJson(await openMail(envelope, peer, identity, box))
  valid(object(packet) && Object.keys(packet).length === 6 && packet.v === 1 &&
    packet.session === session && check(packet.label, 'label') &&
    ['open', 'close', 'ack', 'message', 'typed'].includes(packet.kind))
  if (packet.kind === 'open') {
    valid(packet.reply === null || check(packet.reply, 'uuid'))
    validateAdvertisement(packet.body)
  } else if (packet.kind === 'ack') valid(check(packet.reply, 'uuid') && packet.body === null)
  else {
    valid(packet.reply === null)
    if (packet.kind === 'typed') registry.validate(packet.body)
    else if (packet.kind === 'message') valid(check(packet.body, 'text'))
    else if (packet.kind === 'close') valid(packet.body === null)
  }
  return packet
}

/** Dispatch only an explicitly authorized local task command to the durable runtime. */
export async function submitCommandTask(runtime, peer, operation, { authorized = false } = {}) {
  valid(authorized === true && object(operation) && operation.op === 'task' &&
    matches(namePattern, operation.action) && object(operation.arguments))
  validateData(operation.arguments)
  return runtime.submit(peer, operation.action, operation.arguments)
}

/** Check an outbound type against local policy before sealing it. */
export function authorizeCommandMessage(value, allowedTypes,
  { allowSensitive = false, allowCancel = false, registry = commandTypes } = {}) {
  registry.validate(value)
  valid(Array.isArray(allowedTypes) && allowedTypes.includes(value.type) &&
    (value.type !== 'latch.secret_ref.v1' || allowSensitive === true) &&
    (value.type !== 'latch.cancel.v1' || allowCancel === true))
  return value
}

/** Direct SDK sender. Applications must persist envelopes for durable retries. */
export class CommandClient {
  constructor({ transport, topic, identity, box, peer, peerId, session, label, allowedTypes, registry = commandTypes }) {
    verifyMailDescriptor(peer, peerId)
    valid(check(session, 'uuid') && check(label, 'label') && Array.isArray(allowedTypes))
    transport.url(topic)
    Object.assign(this, { transport, topic, identity, peer, peerId, session, label, registry,
      own: createMailDescriptor(identity, box), allowedTypes: [...allowedTypes] })
  }
  async sendTyped(value, { allowSensitive = false, allowCancel = false } = {}) {
    authorizeCommandMessage(value, this.allowedTypes, { allowSensitive, allowCancel, registry: this.registry })
    const envelope = await sealCommandMessage(this.identity, this.peer, this.peerId,
      this.session, this.label, value, this.registry)
    const eventId = await this.transport.publish(this.topic, envelope, this.own)
    return { id: envelope.id, eventId }
  }
  sendMessage(text) {
    return this.sendTyped({ type: 'latch.message.v1', body: { text } })
  }
  sendContext(label, text, revision) {
    const body = { label, text }
    if (revision !== undefined) body.revision = revision
    return this.sendTyped({ type: 'latch.context.v1', body })
  }
  sendSecretRef(reference, { authorized = false } = {}) {
    return this.sendTyped({ type: 'latch.secret_ref.v1', body: { reference } }, { allowSensitive: authorized === true })
  }
  requestCancel(taskId, { authorized = false } = {}) {
    return this.sendTyped({ type: 'latch.cancel.v1', body: { task_id: taskId } }, { allowCancel: authorized === true })
  }
  requestTask(runtime, action, args, { authorized = false } = {}) {
    return submitCommandTask(runtime, this.peerId, { op: 'task', action, arguments: args }, { authorized })
  }
}
