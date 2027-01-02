/** TCP peer: cleartext or TLS 1.3 with peer_id binding. */
import net from 'node:net'
import tls from 'node:tls'
import { randomUUID, randomBytes } from 'node:crypto'
import { readFrame, writeFrame } from './framing.js'
import { Identity, InviteError, Err, createInvite, verifyInvite } from './identity.js'
import { requiredScopeForTask, taskRegistry } from './scopes.js'
import { IdentityRateLimiter, PolicyRunner, RevocationStore, handshakeMessage, inviteFingerprint, verifyClientProof } from './security.js'
import {
  assertPeerCertificate,
  buildTlsMaterial,
  clientTlsOptions,
  peerIdFromCertPem,
  tlsInsecureLabEnabled,
} from './tlsutil.js'

function defaultTaskHandler(msg) {
  const payload = msg?.payload || {}
  const task = payload.task || 'get_session_summary'
  let body
  if (task === 'tool.echo') {
    body = {
      task,
      echo: payload.args || {},
      note: 'scoped tool right — invite must include tool.echo',
    }
  } else if (task === 'get_session_summary') {
    body = {
      task,
      client_peer_id: msg?.from,
      server_peer_id: msg?.to,
      request_id: msg?.id,
    }
  } else {
    throw new Error('handler_not_registered')
  }
  return {
    id: msg?.id || randomUUID(),
    type: 'task.result',
    payload: body,
    from: msg?.to,
    to: msg?.from,
  }
}

export class PeerServer {
  constructor(identity, { host = '127.0.0.1', port = 0, onTask = null, encrypted = true,
    taskScopes = {}, maxConnections = 64, handshakeTimeout = 10000, idleTimeout = 60000,
    requestsPerMinute = 120, authorize = null, revocationDb = null, allowBearerInvites = false,
    onSecurityEvent = null, policyTimeout = 3000, distributedPolicy = null, production = false } = {}) {
    if (production && (!encrypted || allowBearerInvites || typeof authorize !== 'function' ||
        typeof revocationDb !== 'string' || !revocationDb.trim() || revocationDb === ':memory:' ||
        revocationDb.startsWith('file:'))) {
      throw new Error('production_requires_tls_authorization_and_persistent_revocation')
    }
    this.identity = identity
    this.host = host
    this.port = port
    this.onTask = onTask || defaultTaskHandler
    this.encrypted = encrypted
    if (!encrypted && !['127.0.0.1', 'localhost'].includes(host)) throw new Error('cleartext_requires_loopback')
    if (![maxConnections, handshakeTimeout, idleTimeout].every(v => Number.isSafeInteger(v) && v > 0)) throw new Error('invalid_server_limits')
    this.taskScopes = taskRegistry(taskScopes)
    this.maxConnections = maxConnections
    this.handshakeTimeout = handshakeTimeout
    this.idleTimeout = idleTimeout
    this.limiter = new IdentityRateLimiter(requestsPerMinute)
    this.policyRunner = new PolicyRunner(maxConnections, policyTimeout)
    this.authorize = authorize
    this.distributedPolicy = distributedPolicy
    this.onSecurityEvent = onSecurityEvent
    this.allowBearerInvites = allowBearerInvites
    this.revocationDb = revocationDb
    this.revocationStore = revocationDb ? new RevocationStore(revocationDb) : null
    this.revoked = new Set()
    this.sockets = new Set()
    this.server = null
    this.bindHost = host
    this.bindPort = 0
    this._tls = null
  }

  async start() {
    if (this.revocationDb && !this.revocationStore) this.revocationStore = new RevocationStore(this.revocationDb)
    if (this.encrypted) this._tls = buildTlsMaterial(this.identity)
    await new Promise((resolve, reject) => {
      const handler = (socket) => this._handle(socket)
      this.server = this.encrypted
        ? tls.createServer({ key: this._tls.keyPem, cert: this._tls.certPem, minVersion: 'TLSv1.3',
          handshakeTimeout: this.handshakeTimeout }, handler)
        : net.createServer(handler)
      this.server.maxConnections = this.maxConnections
      this.server.on('connection', socket => {
        this.sockets.add(socket)
        socket.once('close', () => this.sockets.delete(socket))
      })
      this.server.once('error', reject)
      this.server.listen(this.port, this.host, () => {
        const addr = this.server.address()
        this.bindHost = addr.address
        this.bindPort = addr.port
        resolve()
      })
    })
    return [this.bindHost, this.bindPort]
  }

  invite({ advertiseHost, scopes = ['session.read'], ttlSeconds = 3600, subjectPeerId = null }) {
    if (subjectPeerId == null && !this.allowBearerInvites) throw new Error('subject_required')
    if (!this.bindPort) throw new Error('server not started')
    return createInvite(this.identity, {
      host: advertiseHost,
      port: this.bindPort,
      scopes,
      ttlSeconds,
      tlsCert: this.encrypted && this._tls ? this._tls.certPem : null,
      subjectPeerId,
    })
  }

  async stop() {
    if (!this.server) return
    for (const socket of this.sockets) socket.destroy()
    await new Promise((resolve) => this.server.close(() => resolve()))
    this.server = null
    this.revocationStore?.close()
    this.revocationStore = null
  }

  revoke(token) {
    const fingerprint = inviteFingerprint(token)
    this.revoked.add(fingerprint)
    this.revocationStore?.revoke(fingerprint)
  }

  rotateTls() {
    if (!this.encrypted || !this.server?.listening) throw new Error('tls_server_not_running')
    const material = buildTlsMaterial(this.identity)
    this.server.setSecureContext({ key: material.keyPem, cert: material.certPem, minVersion: 'TLSv1.3' })
    this._tls = material
  }

  _checkActive(payload, fingerprint) {
    if (this.revoked.has(fingerprint) || this.revocationStore?.contains(fingerprint) || payload.expires <= Math.floor(Date.now() / 1000)) {
      throw new InviteError('invite_inactive')
    }
  }

  _event(decision, peerId = null, task = null) {
    try { this.onSecurityEvent?.({ timestamp: Math.floor(Date.now() / 1000), decision, peerId, task }) } catch { /* telemetry only */ }
  }

  async _handle(socket) {
    socket.on('error', () => socket.destroy())
    try {
      socket.setTimeout(this.handshakeTimeout, () => socket.destroy())
      const hello = await readFrame(socket, 64 * 1024)
      if (hello.type !== 'hello' || hello.version !== 2) throw new InviteError('malformed_handshake')
      const token = hello?.invite
      if (typeof token !== 'string') {
        writeFrame(socket, { type: 'error', error: Err.MALFORMED_TOKEN })
        return
      }
      let payload
      try {
        payload = verifyInvite(token)
      } catch (e) {
        writeFrame(socket, { type: 'error', error: e.message })
        return
      }
      if (payload.peer_id !== this.identity.peerId) {
        writeFrame(socket, { type: 'error', error: Err.INVALID_SIGNATURE })
        return
      }
      const fingerprint = inviteFingerprint(token)
      this._checkActive(payload, fingerprint)
      if (payload.subject_peer_id == null && !this.allowBearerInvites) throw new InviteError('subject_required')
      if (payload.subject_peer_id != null && payload.subject_peer_id !== hello.peer_id) throw new InviteError('client_auth_failed')
      const nonce = randomBytes(32).toString('hex')
      const message = handshakeMessage(token, nonce, hello.peer_id, this.identity.peerId)
      writeFrame(socket, { type: 'hello.challenge', nonce, peer_id: this.identity.peerId })
      const proof = await readFrame(socket, 4096)
      if (proof.type !== 'hello.proof') throw new InviteError('client_auth_failed')
      verifyClientProof(hello.public_key, hello.peer_id, proof.signature, message)
      this._checkActive(payload, fingerprint)
      socket.setTimeout(this.idleTimeout)
      const grantedScopes = Array.isArray(payload.scopes)
        ? payload.scopes.filter((scope) => typeof scope === 'string')
        : []
      writeFrame(socket, {
        type: 'hello.ok',
        peer_id: this.identity.peerId,
        public_key: this.identity.publicKeyB64(),
        transport: this.encrypted ? 'tls1.3' : 'tcp-clear',
        scopes: grantedScopes,
      })
      for (;;) {
        const msg = await readFrame(socket)
        this._checkActive(payload, fingerprint)
        if (msg.from !== hello.peer_id || msg.to !== this.identity.peerId) throw new InviteError('peer_mismatch')
        const mtype = msg?.type
        if (mtype !== 'close' && !this.limiter.allow(hello.peer_id)) {
          this._event('rate_limited', hello.peer_id)
          writeFrame(socket, { id: msg.id, type: 'error', payload: { error: 'rate_limited' }, from: this.identity.peerId, to: hello.peer_id })
          continue
        }
        if (mtype === 'ping') {
          writeFrame(socket, {
            id: msg.id || randomUUID(),
            type: 'pong',
            payload: msg.payload || {},
            from: this.identity.peerId,
            to: msg.from,
          })
          continue
        }
        if (mtype === 'task.request') {
          const task = msg?.payload?.task
          const need = requiredScopeForTask(task, this.taskScopes)
          if (need == null || !grantedScopes.includes(need)) {
            this._event('scope_denied', hello.peer_id, need == null ? null : task)
            writeFrame(socket, {
              id: msg.id || randomUUID(),
              type: 'error',
              payload: {
                error: Err.SCOPE_DENIED,
                task,
                required_scope: need,
                granted_scopes: grantedScopes,
              },
              from: this.identity.peerId,
              to: msg.from,
            })
            continue
          }
          const body = msg.payload
          if (Object.keys(body).some(k => !['task', 'args'].includes(k)) ||
              ('args' in body && (!body.args || typeof body.args !== 'object' || Array.isArray(body.args)))) {
            writeFrame(socket, { id: msg.id, type: 'error', payload: { error: 'invalid_request' }, from: this.identity.peerId, to: hello.peer_id })
            continue
          }
          if (this.authorize) {
            const permitted = await this.policyRunner.permits(this.authorize, hello.peer_id, task, body.args || {})
            if (!permitted) {
              this._event('access_denied', hello.peer_id, task)
              writeFrame(socket, { id: msg.id, type: 'error', payload: { error: 'access_denied' }, from: this.identity.peerId, to: hello.peer_id })
              continue
            }
          }
          if (this.distributedPolicy && !await this.policyRunner.permits(this.distributedPolicy,
            { issuer: this.identity.peerId, fingerprint, subject: hello.peer_id, task })) {
            this._event('access_denied', hello.peer_id, task)
            writeFrame(socket, { id: msg.id, type: 'error', payload: { error: 'access_denied' }, from: this.identity.peerId, to: hello.peer_id })
            continue
          }
          this._checkActive(payload, fingerprint)
          this._event('allowed', hello.peer_id, task)
          try {
            const result = await this.onTask(msg)
            if (!result?.payload || typeof result.payload !== 'object' || Array.isArray(result.payload)) throw new Error()
            writeFrame(socket, { id: msg.id, type: 'task.result', payload: result.payload,
              from: this.identity.peerId, to: hello.peer_id })
          } catch {
            writeFrame(socket, { id: msg.id, type: 'error', payload: { error: 'task_failed' }, from: this.identity.peerId, to: hello.peer_id })
          }
          continue
        }
        if (mtype === 'close') return
        writeFrame(socket, {
          id: msg.id || randomUUID(),
          type: 'error',
          payload: { error: `unknown_type:${mtype}` },
          from: this.identity.peerId,
          to: msg.from,
        })
      }
    } catch {
      // connection closed / bad frame
    } finally {
      socket.destroy()
    }
  }
}

export class PeerSession {
  constructor(identity, token, { encrypted = true, timeout = 10000, tlsInsecureLab = false,
    taskScopes = {}, expectedPeerId = null, dialer = null } = {}) {
    this.identity = identity
    this.token = token
    this.encrypted = encrypted
    this.timeout = timeout
    this.dialer = dialer
    if (dialer && !encrypted) throw new InviteError('tls_required')
    this.tlsInsecureLab = tlsInsecureLabEnabled(tlsInsecureLab)
    this.invite = verifyInvite(token)
    if (expectedPeerId != null && this.invite.peer_id !== expectedPeerId) throw new InviteError(Err.PEER_MISMATCH)
    if (!encrypted && this.invite.tls_cert) throw new InviteError('tls_required')
    if (!encrypted && !['127.0.0.1', 'localhost'].includes(this.invite.address.host)) throw new InviteError('cleartext_requires_loopback')
    this.taskScopes = taskRegistry(taskScopes)
    this.scopes = Array.isArray(this.invite.scopes) ? [...this.invite.scopes] : []
    this.remotePeerId = this.invite.peer_id
    this._socket = null
    this._busy = false
  }

  async open() {
    if (this._socket) return
    const host = this.invite.address.host
    const port = Number(this.invite.address.port)
    const transport = this.dialer ? await this.dialer(host, port, this.remotePeerId) : null
    const socket = await new Promise((resolve, reject) => {
      const onErr = (e) => reject(e)
      let sock
      if (this.encrypted) {
        const pinned = this.invite.tls_cert
        if (!this.tlsInsecureLab) {
          if (typeof pinned !== 'string') throw new InviteError(Err.TLS_CERT_REQUIRED)
          if (peerIdFromCertPem(pinned) !== this.remotePeerId) throw new InviteError(Err.PEER_MISMATCH)
        }
        sock = tls.connect(
          {
            ...(transport ? { socket: transport } : { port }),
            ...clientTlsOptions({
              host,
              pinnedCertPem: typeof pinned === 'string' ? pinned : null,
              expectedPeerId: this.remotePeerId,
              insecureLab: this.tlsInsecureLab,
            }),
          },
          () => {
            sock.off('error', onErr)
            resolve(sock)
          },
        )
      } else {
        sock = net.connect({ host, port }, () => {
          sock.off('error', onErr)
          resolve(sock)
        })
      }
      sock.setTimeout(this.timeout)
      sock.on('error', onErr)
      sock.on('timeout', () => {
        reject(new Error('timeout'))
        sock.destroy()
      })
      sock.on('error', () => sock.destroy())
    })
    try {
      if (this.encrypted) {
        assertPeerCertificate(socket, {
          expectedPeerId: this.remotePeerId,
          pinnedCertPem: this.tlsInsecureLab ? null : this.invite.tls_cert,
        })
      }
      writeFrame(socket, {
        type: 'hello',
        version: 2,
        peer_id: this.identity.peerId,
        public_key: this.identity.publicKeyB64(),
        invite: this.token,
      })
      const challenge = await readFrame(socket, 4096)
      if (challenge.type !== 'hello.challenge' || challenge.peer_id !== this.remotePeerId) throw new InviteError(Err.PEER_MISMATCH)
      const message = handshakeMessage(this.token, challenge.nonce, this.identity.peerId, this.remotePeerId)
      writeFrame(socket, { type: 'hello.proof', signature: this.identity.sign(message).toString('base64') })
      const helloOk = await readFrame(socket, 64 * 1024)
      if (helloOk.type === 'error') throw new InviteError(String(helloOk.error))
      if (helloOk.peer_id !== this.remotePeerId) throw new InviteError(Err.PEER_MISMATCH)
      this._socket = socket
    } catch (e) {
      socket.destroy()
      throw e
    }
  }

  async ask(task = 'get_session_summary', { args = null } = {}) {
    if (!this._socket) throw new Error('session not open')
    const need = requiredScopeForTask(task, this.taskScopes)
    if (need == null) throw new InviteError('unknown_task')
    if (!this.scopes.includes(need)) throw new InviteError(Err.scopeNotGranted(need))
    const taskPayload = { task }
    if (args != null) taskPayload.args = args
    if (this._busy) throw new Error('session_busy')
    this._busy = true
    const id = randomUUID()
    try {
      writeFrame(this._socket, {
      id,
      type: 'task.request',
      payload: taskPayload,
      from: this.identity.peerId,
      to: this.remotePeerId,
      })
      const result = await readFrame(this._socket)
      if (result.id !== id || result.from !== this.remotePeerId || result.to !== this.identity.peerId ||
          !['task.result', 'error'].includes(result.type)) {
        await this.close()
        throw new InviteError('invalid_response')
      }
      return result
    } catch (error) {
      await this.close()
      throw error
    } finally {
      this._busy = false
    }
  }

  async close() {
    const sock = this._socket
    this._socket = null
    if (!sock) return
    try {
      writeFrame(sock, { type: 'close', from: this.identity.peerId, to: this.remotePeerId })
    } catch {
      /* ignore */
    }
    sock.destroy()
  }
}

export class PeerClient {
  constructor(identity, { encrypted = true, tlsInsecureLab = false, taskScopes = {}, expectedPeerId = null, dialer = null, production = false } = {}) {
    if (production && (!encrypted || tlsInsecureLab || typeof expectedPeerId !== 'string' ||
        !/^[0-9a-f]{64}$/.test(expectedPeerId))) {
      throw new Error('production_requires_tls_and_expected_peer_id')
    }
    this.identity = identity
    this.encrypted = encrypted
    this.tlsInsecureLab = tlsInsecureLab
    this.taskScopes = taskScopes
    this.expectedPeerId = expectedPeerId
    this.dialer = dialer
  }

  session(token, { timeout = 10000 } = {}) {
    return new PeerSession(this.identity, token, {
      encrypted: this.encrypted,
      timeout,
      tlsInsecureLab: this.tlsInsecureLab,
      taskScopes: this.taskScopes,
      expectedPeerId: this.expectedPeerId,
      dialer: this.dialer,
    })
  }

  async ask(token, { task = 'get_session_summary', args = null, timeout = 10000 } = {}) {
    const need = requiredScopeForTask(task, taskRegistry(this.taskScopes))
    if (need == null) throw new InviteError('unknown_task')
    verifyInvite(token, { requiredScope: need })
    const sess = this.session(token, { timeout })
    await sess.open()
    try {
      return await sess.ask(task, { args })
    } finally {
      await sess.close()
    }
  }
}

export { Identity, defaultTaskHandler }
