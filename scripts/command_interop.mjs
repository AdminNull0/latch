// Test helper. Ephemeral test keys arrive on stdin and are never printed.
import { createPrivateKey } from 'node:crypto'
import { Identity, parseCommand, expandMacro, commandTypes, sealCommandMessage, openCommandMessage } from '../packages/node/src/index.js'

let input = ''
for await (const chunk of process.stdin) input += chunk
const x = JSON.parse(input)
let result
if (x.op === 'parse') result = parseCommand(x.text)
else if (x.op === 'vectors') result = x.values.map(value => {
  try { commandTypes.validate(value); return true } catch { return false }
})
else if (x.op === 'macro') result = expandMacro(x.name, x.parameters, x.macros)
else if (x.op === 'validate') result = typedMessage(x.type, x.body)
else {
  const identity = Identity.fromSeed(Buffer.from(x.seed, 'hex'))
  const box = createPrivateKey({ key: Buffer.from(x.box, 'base64'), format: 'der', type: 'pkcs8' })
  if (x.op === 'seal') result = await sealCommandMessage(identity, x.peer, x.peer.peer_id, x.session, x.label, x.value)
  else if (x.op === 'open') result = await openCommandMessage(x.envelope, x.peer, identity, box, x.session)
  else throw new Error('unknown operation')
}
process.stdout.write(JSON.stringify(result))
