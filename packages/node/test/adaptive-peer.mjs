// Public-network integration peer. Only fixed test messages are sent.
import { Channel } from '../src/channel.js'
import { setTimeout as sleep } from 'node:timers/promises'

const channel = new Channel(process.argv[2])
await channel.start()
const controller = new AbortController()
const worker = channel.run({ interval: 1, signal: controller.signal })
const deadline = Date.now() + 150000
let replied = false
try {
  while (Date.now() < deadline) {
    for (const message of await channel.inbox()) {
      if (message.value?.body?.text !== 'python probe') throw new Error('unexpected message')
      if (!replied) {
        await channel.send('node probe')
        replied = true
      }
    }
    if (replied && channel.status().pending === 0) break
    await sleep(500)
  }
  if (!replied || channel.status().pending !== 0) throw new Error('probe timed out')
} finally {
  controller.abort()
  await worker
}
