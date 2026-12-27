import { Identity, PeerClient } from '../packages/node/src/index.js'
import { createInterface } from 'node:readline'
import net from 'node:net'

const identity = Identity.load('/keys/identity.json')
const input = createInterface({ input: process.stdin })
async function execute(request) {
  const started = performance.now()
  try {
    const dialer = request.forwardPort ? () => new Promise((resolve, reject) => {
      const socket = net.connect({ host: '127.0.0.1', port: request.forwardPort })
      socket.once('error', reject)
      socket.once('connect', () => { socket.off('error', reject); resolve(socket) })
    }) : null
    const client = new PeerClient(identity, { expectedPeerId: request.serverId, dialer })
    const result = await client.ask(request.token, { task: request.task, args: request.args, timeout: 8000 })
    return { type: result.type, error: result.payload?.error ?? null, elapsedMs: performance.now() - started }
  } catch (error) {
    return { type: 'exception', error: String(error.message).slice(0, 100), elapsedMs: performance.now() - started }
  }
}
for await (const line of input) {
  const request = JSON.parse(line)
  const result = Array.isArray(request) ? await Promise.all(request.map(execute)) : await execute(request)
  console.log(JSON.stringify(result))
}
