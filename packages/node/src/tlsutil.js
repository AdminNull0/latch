/** TLS material with CN = peer_id (mirror of Python S-01). */
import selfsigned from 'selfsigned'
import { X509Certificate } from 'node:crypto'
import net from 'node:net'
import { InviteError, Err } from './identity.js'

/** Explicit lab escape hatch. Off unless the caller sets the flag or this env var to "1". */
export const TLS_INSECURE_LAB_ENV = 'LATCH_TLS_INSECURE_LAB'

export function tlsInsecureLabEnabled(flag = false) {
  if (flag || String(process.env[TLS_INSECURE_LAB_ENV] || '').trim() === '1') {
    throw new InviteError('insecure_tls_disabled')
  }
  return false
}

export function buildTlsMaterial(identity) {
  const attrs = [
    { name: 'commonName', value: identity.peerId },
    { name: 'organizationName', value: 'Latch' },
  ]
  const pems = selfsigned.generate(attrs, {
    keySize: 2048,
    algorithm: 'sha256',
    days: 30,
    extensions: [{ name: 'basicConstraints', cA: false }],
  })
  return { certPem: pems.cert, keyPem: pems.private }
}

export function peerIdFromCertPem(certPem) {
  if (!certPem) return null
  const x = new X509Certificate(certPem)
  const cn = x.subject
    .split('\n')
    .map((line) => line.trim())
    .find((line) => line.startsWith('CN='))
  if (cn) return cn.slice(3)
  const m = /(?:^|\n)CN=([0-9a-f]{64})/i.exec(String(x.subject))
  return m ? m[1] : null
}

export function peerIdFromTlsSocket(socket) {
  const peer = socket.getPeerCertificate?.(true)
  if (peer?.subject?.CN) return peer.subject.CN
  if (peer?.raw) {
    const x = new X509Certificate(peer.raw)
    const m = /(?:^|\n)CN=([0-9a-f]{64})/i.exec(x.subject)
    if (m) return m[1]
  }
  const modern = socket.getPeerX509Certificate?.()
  if (modern?.subject) {
    const cn = String(modern.subject)
      .split('\n')
      .map((line) => line.trim())
      .find((line) => line.startsWith('CN='))
    if (cn) return cn.slice(3)
    const m = /(?:^|\n)CN=([0-9a-f]{64})/i.exec(String(modern.subject))
    if (m) return m[1]
  }
  return null
}

export function clientTlsOptions({ host, pinnedCertPem, expectedPeerId, insecureLab = false }) {
  const insecure = tlsInsecureLabEnabled(insecureLab)
  if (!insecure && !pinnedCertPem) {
    throw new InviteError(Err.TLS_CERT_REQUIRED)
  }
  const options = {
    host,
    minVersion: 'TLSv1.3',
    rejectUnauthorized: !insecure,
  }
  // RFC 6066: SNI must not be an IP address. Identity is the pinned cert + CN.
  if (host && !net.isIP(host)) options.servername = host
  if (!insecure) {
    options.ca = [pinnedCertPem]
    options.checkServerIdentity = (_servername, cert) => {
      const cn = cert?.subject?.CN || peerIdFromCertPem(pinnedCertPem)
      if (cn !== expectedPeerId) {
        return new Error(Err.PEER_MISMATCH)
      }
      return undefined
    }
  }
  return options
}

export function assertPeerCertificate(socket, { expectedPeerId, pinnedCertPem }) {
  const bound = peerIdFromTlsSocket(socket)
  if (bound !== expectedPeerId) throw new InviteError(Err.PEER_MISMATCH)
  if (pinnedCertPem) {
    const presented = socket.getPeerX509Certificate?.()
    if (presented) {
      const pinned = new X509Certificate(pinnedCertPem)
      if (presented.fingerprint256 !== pinned.fingerprint256) {
        throw new InviteError(Err.PEER_MISMATCH)
      }
    } else {
      const raw = socket.getPeerCertificate?.(true)?.raw
      if (!raw) throw new InviteError(Err.PEER_MISMATCH)
      const presentedCert = new X509Certificate(raw)
      const pinned = new X509Certificate(pinnedCertPem)
      if (presentedCert.fingerprint256 !== pinned.fingerprint256) {
        throw new InviteError(Err.PEER_MISMATCH)
      }
    }
  }
}
