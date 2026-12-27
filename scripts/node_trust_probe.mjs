// Docker test helper for cross-runtime trust administration.
import { TaskStore, TrustStore } from '../packages/node/src/index.js'
let input = ''
for await (const chunk of process.stdin) input += chunk
const x = JSON.parse(input)
const trust = new TrustStore(new TaskStore(x.path, x.owner))
let result
if (x.command === 'approve') result = trust.approve(x.descriptor, x.peer)
else if (x.command === 'rotate') result = trust.rotate(x.peer, x.descriptor, x.fingerprint)
else if (x.command === 'revoke') { trust.revoke(x.peer, x.fingerprint); result = true }
else if (x.command === 'snapshot') result = Object.fromEntries(trust.snapshot())
else throw new Error('invalid command')
process.stdout.write(JSON.stringify(result))
