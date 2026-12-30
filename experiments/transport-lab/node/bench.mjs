import { createLibp2p } from 'libp2p'
import { tcp } from '@libp2p/tcp'
import { noise } from '@chainsafe/libp2p-noise'
import { yamux } from '@chainsafe/libp2p-yamux'
import { identify } from '@libp2p/identify'
import { circuitRelayServer, circuitRelayTransport } from '@libp2p/circuit-relay-v2'
import { multiaddr } from '@multiformats/multiaddr'
import { createHash } from 'node:crypto'
import { lookup } from 'node:dns/promises'
import { access, readFile, rename, writeFile } from 'node:fs/promises'
import { once } from 'node:events'
import { setTimeout as sleep } from 'node:timers/promises'
import { performance } from 'node:perf_hooks'

const root = '/exchange'
const role = process.argv[2]
const protocol = '/latch-benchmark/1'
const chunkSize = 16384
const block = Buffer.from(Array.from({ length: 256 }, (_, i) => i))
const data = Buffer.concat(Array(64).fill(block))
const relayMode = process.env.LIBP2P_RELAY === '1'
const defaultLimits = process.env.LIBP2P_RELAY_DEFAULT === '1'
const log = fields => console.log(JSON.stringify({ mode: relayMode ? (defaultLimits ? 'libp2p-relay-default' : 'libp2p-relay') : 'libp2p', ...fields }))

async function publish(name, value) {
  await writeFile(root + '/' + name + '.tmp', JSON.stringify(value), { mode: 0o600 })
  await rename(root + '/' + name + '.tmp', root + '/' + name)
}
async function waitFile(name) {
  for (let i = 0; i < 1800; i++) {
    try { return JSON.parse(await readFile(root + '/' + name, 'utf8')) }
    catch (e) { if (e.code !== 'ENOENT') throw e }
    await sleep(50)
  }
  throw new Error('file_timeout')
}
async function writeFrame(stream, frame) {
  if (frame.length > chunkSize + 1) throw new Error('frame_too_large')
  const header = Buffer.alloc(4)
  header.writeUInt32BE(frame.length)
  if (!stream.send(Buffer.concat([header, frame]))) await once(stream, 'drain')
}
async function* frames(stream) {
  let pending = Buffer.alloc(0)
  for await (const part of stream) {
    pending = Buffer.concat([pending, Buffer.from(part.subarray())])
    while (pending.length >= 4) {
      const size = pending.readUInt32BE()
      if (size > chunkSize + 1) throw new Error('frame_too_large')
      if (pending.length < size + 4) break
      const frame = pending.subarray(4, size + 4)
      pending = pending.subarray(size + 4)
      yield frame
    }
  }
  if (pending.length) throw new Error('truncated_frame')
}
async function receive(stream) {
  let hash, count = 0, expected = 0
  for await (const frame of frames(stream)) {
    const kind = String.fromCharCode(frame[0])
    if (kind === 'H' && !hash) {
      expected = Number(frame.subarray(1).toString())
      if (!Number.isSafeInteger(expected) || expected < 0 || expected > 104857600) throw new Error('invalid_size')
      hash = createHash('sha256'); count = 0
    } else if (kind === 'D' && hash) {
      count += frame.length - 1
      if (count > expected) throw new Error('size_exceeded')
      hash.update(frame.subarray(1))
    } else if (kind === 'E' && hash && count === expected) {
      await writeFrame(stream, Buffer.concat([Buffer.from('A'), hash.digest()]))
      hash = null
    } else if (kind === 'Q' && !hash) {
      await writeFrame(stream, Buffer.from('Z'))
      return
    } else throw new Error('invalid_frame')
  }
  throw new Error('unexpected_stream_end')
}
async function send(stream, connectMs) {
  const replies = frames(stream)[Symbol.asyncIterator]()
  const sizes = (process.env.SIZES ?? '1,1024,131072,1048576').split(',').map(Number)
  const rounds = Number(process.env.ROUNDS ?? 3)
  if (!Number.isSafeInteger(rounds) || rounds < 1 || rounds > 100 ||
      sizes.some(n => !Number.isSafeInteger(n) || n < 1 || n > 104857600)) throw new Error('invalid_config')
  for (const size of sizes) for (let round = 1; round <= rounds; round++) {
    const start = performance.now()
    await writeFrame(stream, Buffer.from('H' + size))
    const hash = createHash('sha256')
    for (let left = size; left > 0;) {
      const chunk = data.subarray(0, Math.min(left, chunkSize))
      hash.update(chunk)
      await writeFrame(stream, Buffer.concat([Buffer.from('D'), chunk]))
      left -= chunk.length
    }
    await writeFrame(stream, Buffer.from('E'))
    const digest = hash.digest()
    const reply = await replies.next()
    if (reply.done || !reply.value.equals(Buffer.concat([Buffer.from('A'), digest]))) throw new Error('digest_mismatch')
    const seconds = (performance.now() - start) / 1000
    log({ bytes: size, round, seconds: +seconds.toFixed(6),
      mib_per_second: +(size / 1048576 / seconds).toFixed(3),
      connect_ms: connectMs, sha256: digest.toString('hex'), status: 'verified' })
  }
  await writeFrame(stream, Buffer.from('Q'))
  const reply = await replies.next()
  if (reply.done || reply.value.toString() !== 'Z') throw new Error('close_ack_missing')
}

async function main() {
  const start = performance.now()
  const relay = relayMode && role !== 'relay' ? await waitFile('relay.json') : null
  const listen = role === 'relay' ? ['/ip4/0.0.0.0/tcp/4001'] :
    relayMode ? (role === 'receiver' ? [relay.address + '/p2p-circuit'] : []) : ['/ip4/0.0.0.0/tcp/4001']
  const node = await createLibp2p({
    addresses: { listen },
    transports: relayMode ? [tcp(), circuitRelayTransport()] : [tcp()],
    connectionEncrypters: [noise()], streamMuxers: [yamux()],
    services: { identify: identify(), ...(role === 'relay' ? {
      circuitRelay: circuitRelayServer({ reservations: { applyDefaultLimit: defaultLimits } })
    } : {}) }
  })
  try {
    if (role === 'relay') {
      const ip = (await lookup('relay', { family: 4 })).address
      await publish('relay.json', { address: `/ip4/${ip}/tcp/4001/p2p/${node.peerId}` })
      await waitFile('sender-done.json')
    } else if (role === 'receiver') {
      let complete, fail
      const done = new Promise((resolve, reject) => { complete = resolve; fail = reject })
      await node.handle(protocol, async (stream, connection) => {
        try {
          if (relayMode && !connection.remoteAddr.toString().includes('/p2p-circuit')) throw new Error('relay_not_selected')
          if (relayMode) log({ role, route: 'relay' })
          await receive(stream)
          log({ role, status: 'completed' })
          await publish('receiver-done.json', {})
          await waitFile('sender-done.json')
          complete()
        } catch (e) { fail(e) }
      }, { runOnLimitedConnection: true })
      const ip = (await lookup('receiver', { family: 4 })).address
      if (relayMode) {
        for (let i = 0; i < 1800 && !node.getMultiaddrs().some(a => a.toString().includes('/p2p-circuit')); i++) await sleep(50)
        if (!node.getMultiaddrs().some(a => a.toString().includes('/p2p-circuit'))) throw new Error('reservation_missing')
      }
      const address = relayMode ? relay.address + '/p2p-circuit/p2p/' + node.peerId :
        `/ip4/${ip}/tcp/4001/p2p/${node.peerId}`
      await publish('libp2p.json', { address })
      await done
    } else {
      const info = await waitFile('libp2p.json')
      const stream = await node.dialProtocol(multiaddr(info.address), protocol, { runOnLimitedConnection: true })
      if (relayMode && !node.getConnections().some(c => c.remoteAddr.toString().includes('/p2p-circuit'))) throw new Error('relay_not_selected')
      const connectMs = +(performance.now() - start).toFixed(3)
      await send(stream, connectMs)
      log({ role, status: 'completed' })
      await publish('sender-done.json', {})
      await waitFile('receiver-done.json')
      await stream.close()
    }
  } finally { await node.stop() }
}
const timer = setTimeout(() => { log({ status: 'failed', error: 'timeout' }); process.exit(1) }, 900000)
main().then(() => clearTimeout(timer)).catch(e => {
  clearTimeout(timer); log({ status: 'failed', error: String(e.message).slice(0, 200) }); process.exitCode = 1
})
