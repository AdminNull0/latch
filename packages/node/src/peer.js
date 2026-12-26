/** TCP peer: cleartext or TLS 1.3 with peer_id binding. */
import net from 'node:net'
import tls from 'node:tls'
import { randomUUID } from 'node:crypto'
import { readFrame, writeFrame } from './framing.js'
import { Identity, InviteError, Err, createInvite, verifyInvite } from './identity.js'
import { requiredScopeForTask } from './scopes.js'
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
  } else {
    body = {
      task,
      done: 3,
      pending: 2,
      files_edited: 2,
      errors: 1,
      note: 'demo summary — replace with real session reader',
    }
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
  constructor(identity, { host = '0.0.0.0', port = 0, onTask = null, encrypted = false } = {}) {
    this.identity = identity
    this.host = host
    this.port = port
    this.onTask = onTask || defaultTaskHandler
    this.encrypted = encrypted
    this.server = null
    this.bindHost = host
    this.bindPort = 0
    this._tls = null
  }

  async start() {
    if (this.encrypted) this._tls = buildTlsMaterial(this.identity)
    await new Promise((resolve, reject) => {
      const handler = (socket) => this._handle(socket)
      this.server = this.encrypted
        ? tls.createServer({ key: this._tls.keyPem, cert: this._tls.certPem, minVersion: 'TLSv1.3' }, handler)
        : net.createServer(handler)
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

  invite({ advertiseHost, scopes = ['session.read'], ttlSeconds = 3600 }) {
    if (!this.bindPort) throw new Error('server not started')
    return createInvite(this.identity, {
      host: advertiseHost,
      port: this.bindPort,
      scopes,
      ttlSeconds,
      tlsCert: this.encrypted && this._tls ? this._tls.certPem : null,
    })
  }

  async stop() {
    if (!this.server) return
    await new Promise((resolve) => this.server.close(() => resolve()))
    this.server = null
  }

  async _handle(socket) {
    try {
      const hello = await readFrame(socket)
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
        const mtype = msg?.type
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
          const task = msg?.payload?.task || 'get_session_summary'
          const need = requiredScopeForTask(String(task))
          if (!grantedScopes.includes(need)) {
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
          writeFrame(socket, this.onTask(msg))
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
  constructor(identity, token, { encrypted = false, timeout = 10000, tlsInsecureLab = false } = {}) {
    this.identity = identity
    this.token = token
    this.encrypted = encrypted
    this.timeout = timeout
    this.tlsInsecureLab = tlsInsecureLabEnabled(tlsInsecureLab)
    this.invite = verifyInvite(token)
    this.scopes = Array.isArray(this.invite.scopes) ? [...this.invite.scopes] : []
    this.remotePeerId = this.invite.peer_id
    this._socket = null
  }

  async open() {
    if (this._socket) return
    const host = this.invite.address.host
    const port = Number(this.invite.address.port)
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
            port,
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
      sock.on('timeout', () => reject(new Error('timeout')))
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
        peer_id: this.identity.peerId,
        public_key: this.identity.publicKeyB64(),
        invite: this.token,
      })
      const helloOk = await readFrame(socket)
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
    const need = requiredScopeForTask(task)
    if (!this.scopes.includes(need)) throw new InviteError(Err.scopeNotGranted(need))
    const taskPayload = { task }
    if (args != null) taskPayload.args = args
    writeFrame(this._socket, {
      id: randomUUID(),
      type: 'task.request',
      payload: taskPayload,
      from: this.identity.peerId,
      to: this.remotePeerId,
    })
    return readFrame(this._socket)
  }

  async close() {
    const sock = this._socket
    this._socket = null
    if (!sock) return
    try {
      writeFrame(sock, { type: 'close' })
    } catch {
      /* ignore */
    }
    sock.destroy()
  }
}

export class PeerClient {
  constructor(identity, { encrypted = false, tlsInsecureLab = false } = {}) {
    this.identity = identity
    this.encrypted = encrypted
    this.tlsInsecureLab = tlsInsecureLab
  }

  session(token, { timeout = 10000 } = {}) {
    return new PeerSession(this.identity, token, {
      encrypted: this.encrypted,
      timeout,
      tlsInsecureLab: this.tlsInsecureLab,
    })
  }

  async ask(token, { task = 'get_session_summary', args = null, timeout = 10000 } = {}) {
    const need = requiredScopeForTask(task)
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
