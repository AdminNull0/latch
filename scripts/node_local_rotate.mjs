// Docker test only. Private test keys arrive over stdin and are never printed.
import { createPrivateKey } from 'node:crypto'
import { TaskStore } from '../packages/node/src/index.js'
let input = ''
for await (const chunk of process.stdin) input += chunk
const x = JSON.parse(input)
const key = b64 => createPrivateKey({ key: Buffer.from(b64, 'base64'), format: 'der', type: 'pkcs8' })
new TaskStore(x.path, x.owner).rotateLocalKey({ peerId: x.owner }, key(x.old), key(x.next))
process.stdout.write('true')
