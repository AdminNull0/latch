import { Identity } from '../packages/node/src/identity.js'
import { PeerClient, PeerServer } from '../packages/node/src/peer.js'
import { createInterface } from 'node:readline'
import net from 'node:net'

const lines = createInterface({ input: process.stdin })
const nextLine = () => new Promise(resolve => lines.once('line', resolve))

if (process.argv[2] === 'server') {
  const server = new PeerServer(Identity.generate(), { allowBearerInvites: true })
  await server.start()
  console.log(server.invite({ advertiseHost: '127.0.0.1', scopes: ['tool.echo'] }))
  await nextLine()
  await server.stop()
  lines.close()
} else if (process.argv[2] === 'client') {
  const token = await nextLine()
  const result = await new PeerClient(Identity.generate()).ask(token, { task: 'tool.echo', args: { n: 7 } })
  console.log(JSON.stringify(result))
  lines.close()
} else if (process.argv[2] === 'mailbox') {
  const request = JSON.parse(await nextLine())
  const taskScopes = Object.fromEntries(['mail.send', 'mail.list', 'mail.read', 'mail.ack'].map(s => [s, s]))
  const client = new PeerClient(Identity.load(process.argv[3]), {
    taskScopes, expectedPeerId: request.serverId,
  })
  const result = await client.ask(request.token, { task: request.task, args: request.args })
  console.log(JSON.stringify(result))
  lines.close()
} else if (process.argv[2] === 'quic') {
  const request = JSON.parse(await nextLine())
  const dialer = (_host, _port, peer) => new Promise((resolve, reject) => {
    if (peer !== request.serverId) return reject(new Error('peer_mismatch'))
    const socket = net.connect({ host: '127.0.0.1', port: request.forwardPort })
    socket.once('error', reject)
    socket.once('connect', () => { socket.off('error', reject); resolve(socket) })
  })
  const client = new PeerClient(Identity.load(process.argv[3]), { dialer, expectedPeerId: request.serverId })
  console.log(JSON.stringify(await client.ask(request.token, { task: 'tool.echo', args: { quic: true } })))
  lines.close()
} else {
  throw new Error('expected server or client')
}
