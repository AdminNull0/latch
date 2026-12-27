/** Ed25519 identity + signed invites (protocol v1 frozen; mirror of Python). */
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto'
import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, linkSync, rmSync } from 'node:fs'
import { dirname } from 'node:path'

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex')
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex')

export class InviteError extends Error {
  constructor(message) {
    super(message)
    this.name = 'InviteError'
  }
}

export function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64url').replace(/=+$/, '')
}

export function b64urlDecode(text) {
  const pad = '='.repeat((4 - (text.length % 4)) % 4)
  return Buffer.from(text + pad, 'base64url')
}

export function b64StdEncode(buf) {
  return Buffer.from(buf).toString('base64')
}

export function b64StdDecode(text) {
  return Buffer.from(text, 'base64')
}

/** Recursive key sort — required for invite canonicalization. */
export function sortKeys(value) {
  if (Array.isArray(value)) return value.map(sortKeys)
  if (value && typeof value === 'object' && !(value instanceof Buffer)) {
    return Object.keys(value)
      .sort()
      .reduce((acc, k) => {
        acc[k] = sortKeys(value[k])
        return acc
      }, {})
  }
  return value
}

export function canonicalJson(obj) {
  // Compact form — must match Python json.dumps(..., separators=(",", ":"))
  return Buffer.from(JSON.stringify(sortKeys(obj)), 'utf8')
}

export function peerIdFromPublicKey(publicKeyBytes) {
  return createHash('sha256').update(publicKeyBytes).digest('hex')
}

function privateKeyFromSeed(seed) {
  if (seed.length !== 32) throw new Error('seed must be 32 bytes')
  return createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]), format: 'der', type: 'pkcs8' })
}

function publicKeyBytesFromPrivate(privateKey) {
  const publicKey = createPublicKey(privateKey)
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  return spki.subarray(ED25519_SPKI_PREFIX.length)
}

export class Identity {
  constructor(seed, privateKey, publicKeyBytes, peerId) {
    this.seed = seed
    this.privateKey = privateKey
    this.publicKeyBytes = publicKeyBytes
    this.peerId = peerId
  }

  static generate() {
    return Identity.fromSeed(randomBytes(32))
  }

  static fromSeed(seed) {
    const buf = Buffer.isBuffer(seed) ? seed : Buffer.from(seed)
    const privateKey = privateKeyFromSeed(buf)
    const publicKeyBytes = publicKeyBytesFromPrivate(privateKey)
    return new Identity(buf, privateKey, publicKeyBytes, peerIdFromPublicKey(publicKeyBytes))
  }

  static load(path) {
    const data = JSON.parse(readFileSync(path, 'utf8'))
    const identity = Identity.fromSeed(b64urlDecode(data.seed))
    if (data.peer_id && data.peer_id !== identity.peerId) {
      throw new Error('peer_id in file does not match seed')
    }
    return identity
  }

  save(path) {
    mkdirSync(dirname(path), { recursive: true })
    const dir = mkdtempSync(dirname(path) + '/.latch-')
    try {
      const temp = dir + '/identity.json'
      writeFileSync(
      temp,
      JSON.stringify(
        {
          seed: b64urlEncode(this.seed),
          public_key: b64urlEncode(this.publicKeyBytes),
          peer_id: this.peerId,
        },
        null,
        2,
      ) + '\n',
      { mode: 0o600, flag: 'wx' },
      )
      linkSync(temp, path)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }

  sign(message) {
    return cryptoSign(null, Buffer.from(message), this.privateKey)
  }

  publicKeyB64() {
    return b64StdEncode(this.publicKeyBytes)
  }
}

export function createInvite(
  identity,
  { host, port, scopes = ['session.read'], ttlSeconds = 3600, expires = null, tlsCert = null, subjectPeerId = null } = {},
) {
  if (!(port >= 1 && port <= 65535)) throw new Error('port out of range')
  const payload = {
    address: { host, port: Number(port) },
    expires: expires != null ? Number(expires) : Math.floor(Date.now() / 1000) + ttlSeconds,
    peer_id: identity.peerId,
    public_key: identity.publicKeyB64(),
    scopes: [...scopes],
  }
  if (tlsCert != null) {
    if (typeof tlsCert !== 'string' || !tlsCert.includes('BEGIN CERTIFICATE')) {
      throw new Error('tls_cert must be a PEM certificate')
    }
    payload.tls_cert = tlsCert
  }
  if (subjectPeerId != null) {
    if (typeof subjectPeerId !== 'string' || !/^[0-9a-f]{64}$/.test(subjectPeerId)) throw new Error('invalid_subject')
    payload.subject_peer_id = subjectPeerId
  }
  const payloadBytes = canonicalJson(payload)
  const signature = identity.sign(payloadBytes)
  return `${b64urlEncode(payloadBytes)}.${b64urlEncode(signature)}`
}

export const Err = {
  MALFORMED_TOKEN: 'malformed_token',
  INVALID_SIGNATURE: 'invalid_signature',
  TOKEN_EXPIRED: 'token_expired',
  PEER_MISMATCH: 'peer_mismatch',
  TLS_CERT_REQUIRED: 'tls_cert_required',
  SCOPE_DENIED: 'scope_denied',
  scopeNotGranted: (scope) => `scope_not_granted:${scope}`,
}

export function verifyInvite(token, { requiredScope = null, now = null } = {}) {
  const nowTs = now != null ? Math.floor(now) : Math.floor(Date.now() / 1000)
  if (typeof token !== 'string' || token.length > 65536) throw new InviteError(Err.MALFORMED_TOKEN)
  const parts = token.split('.')
  if (parts.length !== 2 || !parts.every(p => /^[A-Za-z0-9_-]+$/.test(p))) throw new InviteError(Err.MALFORMED_TOKEN)
  let payloadBytes
  let signature
  let payload
  try {
    payloadBytes = b64urlDecode(parts[0])
    signature = b64urlDecode(parts[1])
    if (b64urlEncode(payloadBytes) !== parts[0] || b64urlEncode(signature) !== parts[1]) throw new Error()
    payload = JSON.parse(payloadBytes.toString('utf8'))
  } catch {
    throw new InviteError(Err.MALFORMED_TOKEN)
  }
  if (!payload || typeof payload.public_key !== 'string' || typeof payload.peer_id !== 'string') {
    throw new InviteError(Err.MALFORMED_TOKEN)
  }
  let publicKeyBytes
  try {
    publicKeyBytes = b64StdDecode(payload.public_key)
  } catch {
    throw new InviteError(Err.MALFORMED_TOKEN)
  }
  if (peerIdFromPublicKey(publicKeyBytes) !== payload.peer_id) {
    throw new InviteError(Err.PEER_MISMATCH)
  }
  const publicKey = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, publicKeyBytes]),
    format: 'der',
    type: 'spki',
  })
  // Verify over exact payload bytes from the token (not re-canonicalized).
  const ok = cryptoVerify(null, payloadBytes, publicKey, signature)
  if (!ok) throw new InviteError(Err.INVALID_SIGNATURE)
  if (!Number.isSafeInteger(payload.expires) || payload.expires <= nowTs) {
    throw new InviteError(Err.TOKEN_EXPIRED)
  }
  if (!Array.isArray(payload.scopes) || !payload.scopes.every(s => typeof s === 'string' && s)) throw new InviteError(Err.MALFORMED_TOKEN)
  if (requiredScope != null && !payload.scopes.includes(requiredScope)) {
    throw new InviteError(Err.scopeNotGranted(requiredScope))
  }
  if (!payload.address || typeof payload.address.host !== 'string' || !payload.address.host ||
      !Number.isInteger(payload.address.port) || payload.address.port < 1 || payload.address.port > 65535) {
    throw new InviteError(Err.MALFORMED_TOKEN)
  }
  if (payload.tls_cert != null && (typeof payload.tls_cert !== 'string' || !payload.tls_cert.includes('BEGIN CERTIFICATE'))) {
    throw new InviteError(Err.MALFORMED_TOKEN)
  }
  if (payload.subject_peer_id != null && (typeof payload.subject_peer_id !== 'string' ||
      !/^[0-9a-f]{64}$/.test(payload.subject_peer_id))) throw new InviteError(Err.MALFORMED_TOKEN)
  return payload
}
