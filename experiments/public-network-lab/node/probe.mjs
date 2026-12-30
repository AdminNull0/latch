import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { performance } from 'node:perf_hooks'

const log = fields => console.log(JSON.stringify(fields))
const hash = data => createHash('sha256').update(data).digest()
const payload = size => Buffer.alloc(size, Buffer.from(Array.from({ length: 256 }, (_, i) => i)))
function deadline(promise, ms, label) {
  let timer
  return Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(label + '_timeout')), ms)
  })]).finally(() => clearTimeout(timer))
}
async function write(socket, bytes) {
  if (!socket.write(bytes)) await once(socket, 'drain')
}
function reader(socket) {
  let buffer = Buffer.alloc(0), wake, error
  socket.on('data', chunk => { buffer = Buffer.concat([buffer, chunk]); wake?.() })
  socket.on('error', e => { error = e; wake?.() })
  socket.on('close', () => { error ??= new Error('socket_closed'); wake?.() })
  return async n => {
    while (buffer.length < n) {
      if (error) throw error
      await new Promise(resolve => { wake = resolve })
      wake = undefined
    }
    const out = buffer.subarray(0, n); buffer = buffer.subarray(n); return out
  }
}

async function hyperswarmProbe() {
  const { default: Hyperswarm } = await import('hyperswarm')
  const topic = randomBytes(32), a = new Hyperswarm(), b = new Hyperswarm()
  const started = performance.now()
  try {
    let accept, connect
    const accepted = new Promise(resolve => { accept = resolve })
    const connected = new Promise(resolve => { connect = resolve })
    b.on('connection', (socket, info) => {
      if (!info.publicKey.equals(a.keyPair.publicKey)) { socket.destroy(); return }
      accept(socket)
    })
    a.on('connection', (socket, info) => {
      if (!info.publicKey.equals(b.keyPair.publicKey)) { socket.destroy(); return }
      connect(socket)
    })
    const bj = b.join(topic, { server: true, client: false })
    const aj = a.join(topic, { server: false, client: true })
    await deadline(Promise.all([bj.flushed(), aj.flushed()]), 90000, 'discovery')
    const [sender, receiver] = await deadline(Promise.all([connected, accepted]), 90000, 'connection')
    const sr = reader(sender), rr = reader(receiver)
    log({ mode: 'hyperswarm-public', phase: 'connected', connect_ms: +(performance.now()-started).toFixed(2) })
    for (const size of [1, 1024, 131072, 1048576]) {
      const data = payload(size), header = Buffer.alloc(4); header.writeUInt32BE(size)
      const start = performance.now()
      await write(sender, header); await write(sender, data)
      const n = (await deadline(rr(4), 30000, 'header')).readUInt32BE()
      if (n !== size) throw new Error('size_mismatch')
      const received = await deadline(rr(n), 30000, 'payload')
      await write(receiver, hash(received))
      if (!(await deadline(sr(32), 30000, 'ack')).equals(hash(data))) throw new Error('digest_mismatch')
      log({ mode: 'hyperswarm-public', bytes: size, seconds: +((performance.now()-start)/1000).toFixed(4),
        sha256: hash(data).toString('hex'), status: 'verified' })
    }
    sender.destroy(); receiver.destroy()
  } finally { await Promise.all([a.destroy(), b.destroy()]) }
}

async function nostrProbe() {
  const { default: WebSocket } = await import('ws')
  const { generateSecretKey, getPublicKey, finalizeEvent, verifyEvent } = await import('nostr-tools/pure')
  const nip44 = await import('nostr-tools/nip44')
  const skA = generateSecretKey(), skB = generateSecretKey()
  const pkA = getPublicKey(skA), pkB = getPublicKey(skB)
  const keyA = nip44.v2.utils.getConversationKey(skA, pkB)
  const keyB = nip44.v2.utils.getConversationKey(skB, pkA)
  // Exclude relay.damus.io after the host security product blocked it.
  for (const relay of ['wss://nos.lol']) {
    let socket
    const start = performance.now()
    try {
      socket = new WebSocket(relay)
      await deadline(once(socket, 'open'), 20000, 'open')
      const messages = []
      let wake
      socket.on('message', raw => { messages.push(JSON.parse(raw.toString())); wake?.() })
      socket.on('error', () => wake?.())
      const next = async predicate => {
        while (true) {
          const index = messages.findIndex(predicate)
          if (index !== -1) return messages.splice(index, 1)[0]
          if (socket.readyState !== WebSocket.OPEN) throw new Error('relay_closed')
          await new Promise(resolve => { wake = resolve })
          wake = undefined
        }
      }
      socket.on('close', () => wake?.())
      const event = finalizeEvent({ kind: 1337, created_at: Math.floor(Date.now()/1000),
        tags: [['p', pkB]], content: nip44.v2.encrypt('latch public probe ' + randomBytes(16).toString('hex'), keyA) }, skA)
      socket.send(JSON.stringify(['EVENT', event]))
      const ok = await deadline(next(m => m[0] === 'OK' && m[1] === event.id), 20000, 'publish')
      if (!ok[2]) throw new Error('relay_rejected: ' + String(ok[3]).slice(0, 100))
      const sub = randomBytes(8).toString('hex')
      socket.send(JSON.stringify(['REQ', sub, { ids: [event.id] }]))
      const result = await deadline(next(m => m[0] === 'EVENT' && m[1] === sub), 20000, 'retrieve')
      if (!verifyEvent(result[2]) || result[2].pubkey !== pkA) throw new Error('signature_invalid')
      if (!nip44.v2.decrypt(result[2].content, keyB).startsWith('latch public probe ')) throw new Error('decrypt_invalid')
      socket.send(JSON.stringify(['CLOSE', sub]))
      log({ mode: 'nostr-public', relay, status: 'verified', seconds: +((performance.now()-start)/1000).toFixed(4) })
    } catch (e) {
      log({ mode: 'nostr-public', relay, status: 'failed', detail: String(e.message).slice(0, 140) })
    } finally { socket?.terminate() }
  }
}

try {
  if (process.argv[2] === 'hyperswarm') await hyperswarmProbe()
  else if (process.argv[2] === 'nostr') await nostrProbe()
  else throw new Error('unknown_probe')
} catch (e) {
  log({ mode: process.argv[2], status: 'failed', detail: String(e.message).slice(0, 140) })
  process.exitCode = 1
}
