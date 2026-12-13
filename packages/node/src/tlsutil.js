/** TLS material with CN = peer_id (mirror of Python S-01). */
import selfsigned from 'selfsigned'
import { X509Certificate } from 'node:crypto'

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
    const m = /(?:^|\n)CN=([0-9a-f]{64})/i.exec(String(modern.subject))
    if (m) return m[1]
  }
  return null
}
