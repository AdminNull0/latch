#!/usr/bin/env node
import { Identity, PeerClient, PeerServer } from '../../packages/node/src/index.js'

const grok = Identity.generate()
const claude = Identity.generate()
const server = new PeerServer(grok, { host: '127.0.0.1', port: 0, encrypted: true })
await server.start()
try {
  const token = server.invite({ advertiseHost: '127.0.0.1', subjectPeerId: claude.peerId })
  console.log(JSON.stringify({ transport: 'tls1.3', grok: grok.peerId }))
  const result = await new PeerClient(claude, { encrypted: true }).ask(token)
  console.log(JSON.stringify(result, null, 2))
  const ok = result.type === 'task.result' && result.payload.server_peer_id === grok.peerId
  console.log(ok ? 'OK' : 'FAIL')
  process.exit(ok ? 0 : 1)
} finally {
  await server.stop()
}
