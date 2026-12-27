// Private Docker test harness. Keys are received on stdin and never printed.
import { createPrivateKey } from 'node:crypto'
import { createInterface } from 'node:readline'
import { Identity, createMailDescriptor, NtfyTransport, TaskStore, TaskRuntime, TrustStore } from '../packages/node/src/index.js'

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity })
let runtime
for await (const line of lines) {
  try {
    const x = JSON.parse(line)
    let result
    if (x.command === 'init') {
      const identity = Identity.fromSeed(Buffer.from(x.seed, 'hex'))
      const box = createPrivateKey({ key: Buffer.from(x.box, 'base64'), format: 'der', type: 'pkcs8' })
      const transport = new NtfyTransport(x.origin, { allowLocalHttp: true })
      const handlers = { 'tool.double': args => {
        if (!Number.isSafeInteger(args.n) || Math.abs(args.n) > 1000) throw new Error('invalid test input')
        return { value: args.n * 2 }
      } }
      const store = new TaskStore(x.path, identity.peerId)
      let trust = x.trusted
      if (x.useTrust) {
        trust = new TrustStore(store)
        for (const [id, desc] of Object.entries(x.trusted)) trust.approve(desc, id)
      }
      runtime = new TaskRuntime(store, transport, x.topic, identity, box, trust, x.grants, handlers, { retrySeconds: 1 })
      result = { peer: identity.peerId, descriptor: createMailDescriptor(identity, box) }
    } else if (x.command === 'submit') result = await runtime.submit(x.peer, 'tool.double', { n: x.n })
    else if (x.command === 'tick') result = await runtime.tick()
    else if (x.command === 'dispatch') result = await runtime.dispatch()
    else if (x.command === 'status') result = await runtime.store.status(x.id, runtime.identity, runtime.box)
    else if (x.command === 'deliveries') result = runtime.store.deliveries()
    else if (x.command === 'due') {
      runtime.store.withDb(db => db.exec("UPDATE latch_task_wire SET next_at=0 WHERE state='pending'"))
      result = true
    } else throw new Error('unknown command')
    process.stdout.write(JSON.stringify({ ok: true, result }) + '\n')
  } catch (e) { process.stdout.write(JSON.stringify({ ok: false, error: e.name }) + '\n') }
}
