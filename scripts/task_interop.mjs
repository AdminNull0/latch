// Local test helper. Private test keys arrive over stdin and are never printed.
import { createPrivateKey } from 'node:crypto'
import { Identity, createMailDescriptor, prepareTask, readTask, prepareResult, readResult, prepareResultReceipt, Agent, NtfyTransport } from '../packages/node/src/index.js'

let input = ''
for await (const chunk of process.stdin) input += chunk
const x = JSON.parse(input)
const identity = Identity.fromSeed(Buffer.from(x.seed, 'hex'))
const box = createPrivateKey({ key: Buffer.from(x.box, 'base64'), format: 'der', type: 'pkcs8' })
const transport = new NtfyTransport('http://127.0.0.1:8080', { allowLocalHttp: true })
const agent = new Agent(identity, box, createMailDescriptor(identity, box), transport)
let result
switch (x.op) {
  case 'describe': result = createMailDescriptor(identity, box); break
  case 'prepare': result = await prepareTask(identity, x.peer, x.peer.peer_id, x.action, x.arguments); break
  case 'read': result = await readTask(x.envelope, x.peer, identity, box); break
  case 'respond': result = await prepareResult(identity, x.peer, x.task_id, x.status, x.result); break
  case 'check': result = await readResult(x.envelope, x.peer, identity, box, x.original); break
  case 'receipt': result = await prepareResultReceipt(x.envelope, x.peer, identity, box, x.original); break
  case 'delegate': result = await agent.delegate(x.topic, x.peer, x.action, x.arguments); break
  case 'poll': result = await transport.readEnvelopes(x.topic, identity.peerId, { [x.peer.peer_id]: x.peer }); break
  case 'reply': result = await agent.respond(x.topic, x.peer, x.task_id, x.status, x.result); break
  default: throw new Error('unknown operation')
}
process.stdout.write(JSON.stringify(result))
