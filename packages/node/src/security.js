import { createHash, createPublicKey, verify } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { createRequire } from 'node:module'
import { openSync, closeSync, constants } from 'node:fs'
import { InviteError, peerIdFromPublicKey } from './identity.js'

const HEX32 = /^[0-9a-f]{64}$/
const SPKI = Buffer.from('302a300506032b6570032100', 'hex')

export function inviteFingerprint(token) {
  return createHash('sha256').update(token, 'ascii').digest('hex')
}

export function handshakeMessage(token, nonce, clientId, serverId) {
  if (![nonce, clientId, serverId].every(v => typeof v === 'string' && HEX32.test(v))) {
    throw new InviteError('malformed_handshake')
  }
  return Buffer.from(['latch-client-auth-v2', inviteFingerprint(token), nonce, clientId, serverId].join('\n'), 'ascii')
}

export function verifyClientProof(publicKey, clientId, signature, message) {
  try {
    if (typeof publicKey !== 'string' || typeof signature !== 'string') throw new Error()
    const key = Buffer.from(publicKey, 'base64')
    const sig = Buffer.from(signature, 'base64')
    if (key.length !== 32 || sig.length !== 64 || peerIdFromPublicKey(key) !== clientId) throw new Error()
    const parsed = createPublicKey({ key: Buffer.concat([SPKI, key]), format: 'der', type: 'spki' })
    if (!verify(null, message, parsed, sig)) throw new Error()
  } catch {
    throw new InviteError('client_auth_failed')
  }
}

export class IdentityRateLimiter {
  constructor(capacity, maxIdentities = 4096) {
    if (![capacity, maxIdentities].every(v => Number.isSafeInteger(v) && v > 0)) throw new Error('invalid_rate_limit')
    this.capacity = capacity
    this.maxIdentities = maxIdentities
    this.buckets = new Map()
  }

  allow(identity) {
    const now = performance.now() / 1000
    if (!this.buckets.has(identity) && this.buckets.size >= this.maxIdentities) {
      for (const [key, bucket] of this.buckets) if (now - bucket.last >= 60) this.buckets.delete(key)
      if (this.buckets.size >= this.maxIdentities) return false
    }
    const { tokens, last } = this.buckets.get(identity) || { tokens: this.capacity, last: now }
    const available = Math.min(this.capacity, tokens + (now - last) * this.capacity / 60)
    const allowed = available >= 1
    this.buckets.set(identity, { tokens: allowed ? available - 1 : available, last: now })
    return allowed
  }
}

export class RevocationStore {
  constructor(path) {
    try {
      const fd = openSync(path, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600)
      closeSync(fd)
    } catch (error) {
      if (error.code !== 'EEXIST') throw error
    }
    const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite')
    this.db = new DatabaseSync(path)
    this.db.exec('PRAGMA busy_timeout = 1000; CREATE TABLE IF NOT EXISTS revoked (fingerprint TEXT PRIMARY KEY)')
    this.insert = this.db.prepare('INSERT OR IGNORE INTO revoked VALUES (?)')
    this.lookup = this.db.prepare('SELECT 1 FROM revoked WHERE fingerprint = ?')
  }

  revoke(fingerprint) { this.insert.run(fingerprint) }
  contains(fingerprint) {
    try { return Boolean(this.lookup.get(fingerprint)) } catch { throw new InviteError('policy_unavailable') }
  }
  close() { this.db.close() }
}

export class PolicyRunner {
  constructor(capacity, timeout) {
    if (![capacity, timeout].every(v => Number.isSafeInteger(v) && v > 0)) throw new Error('invalid_policy_limits')
    this.capacity = capacity
    this.timeout = timeout
    this.active = 0
  }

  async permits(callback, ...args) {
    if (this.active >= this.capacity) return false
    const deadline = performance.now() + this.timeout
    this.active++
    let timer
    const work = Promise.resolve().then(() => callback(...args))
      .then(value => value === true, () => false).finally(() => { this.active-- })
    const timeout = new Promise(resolve => { timer = setTimeout(() => resolve(false), this.timeout) })
    try {
      const permitted = await Promise.race([work, timeout])
      // A synchronous callback or a chain of microtasks can delay the timer.
      // Never accept a decision that arrived after the monotonic deadline.
      return permitted === true && performance.now() < deadline
    } finally { clearTimeout(timer) }
  }
}
