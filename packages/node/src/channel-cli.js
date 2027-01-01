#!/usr/bin/env node
import { parseArgs } from 'node:util'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { readFileSync, writeFileSync, renameSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { Channel } from './channel.js'
import { setupChannel, channelOffer, pairChannel, labelChannel } from './channel-state.js'
import { loadChannelPolicy, validateChannelPolicy } from './channel-policy.js'
import { parseCommand, parseCommandJson, expandMacro } from './commands.js'

const input = async () => {
  let text = ''
  for await (const chunk of process.stdin) {
    text += chunk
    if (Buffer.byteLength(text) > 8192) throw new Error('input too large')
  }
  return text.replace(/\r?\n$/, '')
}
const write = x => console.log(JSON.stringify(x))
const read = path => parseCommandJson(readFileSync(path, 'utf8'))
const fail = () => { throw new Error('invalid arguments') }
const wait = ms => new Promise(resolve => setTimeout(resolve, ms))
async function launch(channel) {
  const child = spawn(process.execPath, [fileURLToPath(import.meta.url), '--state', channel.root, '_supervise'],
    { detached: true, stdio: 'ignore', windowsHide: true })
  child.unref()
  for (let i = 0; i < 50 && !channel.status().listener_alive; i++) await wait(100)
}
async function execute(channel, op, flags) {
  if (op.op === 'macro') {
    const { policy, registry } = loadChannelPolicy(channel.root)
    const parameters = flags.parameters ? read(flags.parameters) : {}
    const steps = expandMacro(op.name, parameters, policy.macros, registry)
    if (steps.some(s => s.op === 'task' || s.value?.type === 'latch.cancel.v1') && !flags['allow-task']) fail()
    if (steps.some(s => s.value?.type === 'latch.secret_ref.v1') && !flags['allow-sensitive']) fail()
    const results = []
    for (const step of steps) results.push(await execute(channel, step, { ...flags, parameters: undefined }))
    return results
  }
  if (['send', 'send_type'].includes(op.op)) return { id: await channel.sendTyped(op.value,
    { allowSensitive: !!flags['allow-sensitive'], allowCancel: !!flags['allow-task'] }) }
  if (op.op === 'task') return { task_id: await channel.submitTask(op.action, op.arguments, { authorized: !!flags['allow-task'] }) }
  if (['open', 'server.on'].includes(op.op)) { await channel.start(); await launch(channel); return channel.status() }
  if (op.op === 'close') { await channel.close(); if (channel.status().state === 'closing') await launch(channel); return channel.status() }
  if (op.op === 'server.off') { channel.stop(); return channel.status() }
  if (['status', 'server.status'].includes(op.op)) return channel.status()
  if (op.op === 'inbox') return { messages: await channel.inbox() }
  if (op.op === 'label') return labelChannel(channel.root, op.value)
  if (op.op === 'result') return channel.taskRuntime().store.status(op.id, channel.identity, channel.box)
  if (op.op === 'ack') {
    const row = channel.db(db => db.prepare('SELECT acked,attempts FROM outgoing WHERE id=?').get(op.id))
    if (!row) fail()
    return { id: op.id, receipt: ['pending', 'received', 'cancelled'][row.acked], attempts: row.attempts }
  }
  if (op.op === 'help') return { commands: ['/msg', '/context', '/type', '/secret', '/task', '/result', '/ack',
    '/macro', '/open', '/close', '/server on|off|status', '/inbox', '/status', '/label', '/help'] }
  fail()
}
async function main() {
  const { values: f, positionals: p } = parseArgs({ allowPositionals: true, options: {
    help: { type: 'boolean', short: 'h' },
    state: { type: 'string', default: join(homedir(), '.latch', 'channel') }, label: { type: 'string' },
    offer: { type: 'string' }, output: { type: 'string' }, 'offer-out': { type: 'string' },
    'expected-peer-id': { type: 'string' }, seconds: { type: 'string' }, limit: { type: 'string' }, parameters: { type: 'string' },
    'allow-task': { type: 'boolean' }, 'allow-sensitive': { type: 'boolean' }, file: { type: 'string' },
    open: { type: 'boolean' },
  } })
  if (f.help) {
    console.log('latch-channel [--state DIRECTORY] COMMAND\n' +
      'Commands: setup, join, offer, pair, label, open, close, server on|off|status|run,\n' +
      'send, retry ID, send-legacy, compat on|off, inbox, wait, status, command, policy, config')
    return
  }
  const [cmd, arg, extra] = p, seconds = f.seconds ? Number(f.seconds) : 3600
  if (['setup', 'join', 'offer'].includes(cmd)) {
    const offer = cmd === 'offer' ? channelOffer(f.state) : setupChannel(f.state, f.label,
      cmd === 'join' ? { offer: read(f.offer), expectedPeerId: f['expected-peer-id'] } : {})
    const path = f.output || f['offer-out']
    if (path) { writeFileSync(path, JSON.stringify(offer) + '\n', { flag: 'wx', mode: 0o600 }); write({ status: 'written', peer_id: offer.descriptor.peer_id }) }
    else write(offer)
    return
  }
  if (cmd === 'pair') { pairChannel(f.state, read(f.offer), f['expected-peer-id']); write({ status: 'paired' }); return }
  if (cmd === 'label') { write(labelChannel(f.state, arg)); return }
  const channel = new Channel(f.state)
  if (cmd === 'server' && arg === 'run') {
    if (f.open) await channel.start(seconds)
    const status = channel.status()
    if (!['open', 'closing'].includes(status.state)) return
    if (status.supervisor_alive) fail()
    const { supervise } = await import('./supervisor.js')
    const controller = new AbortController()
    const interrupt = () => controller.abort()
    process.once('SIGTERM', interrupt); process.once('SIGINT', interrupt)
    try { await supervise(channel, fileURLToPath(import.meta.url), { signal: controller.signal }) }
    finally { process.removeListener('SIGTERM', interrupt); process.removeListener('SIGINT', interrupt) }
    return
  }
  if (cmd === '_listen') { await channel.run(); return }
  if (cmd === '_supervise') {
    const { supervise } = await import('./supervisor.js')
    await supervise(channel, fileURLToPath(import.meta.url)); return
  }
  if (cmd === 'open' || (cmd === 'server' && arg === 'on')) {
    await channel.start(seconds); await launch(channel); write(channel.status()); return
  }
  if (cmd === 'server' && arg === 'off') { channel.stop(); write(channel.status()); return }
  if (cmd === 'status' || (cmd === 'server' && arg === 'status')) { write(channel.status()); return }
  if (cmd === 'close') { await channel.close(); if (channel.status().state === 'closing') await launch(channel); write(channel.status()); return }
  if (cmd === 'send') { write({ id: await channel.send(await input()) }); return }
  if (cmd === 'retry') { write(channel.retry(arg)); return }
  if (cmd === 'send-legacy') { write({ id: await channel.sendLegacy(await input()) }); return }
  if (cmd === 'compat' && ['on', 'off'].includes(arg)) { channel.setLegacy(arg === 'on'); write({ legacy: arg === 'on' }); return }
  if (cmd === 'inbox') { write({ messages: await channel.inbox() }); return }
  if (cmd === 'inbox-claim') {
    write({ messages: await channel.claimInbox(f.seconds ? Number(f.seconds) : 60, f.limit ? Number(f.limit) : 20) }); return
  }
  if (cmd === 'inbox-complete') {
    const data = parseCommandJson(await input())
    if (!data || Object.keys(data).sort().join(',') !== 'id,token') fail()
    write(channel.completeInbox(data.id, data.token)); return
  }
  if (cmd === 'wait') {
    const duration = f.seconds ? seconds : 30
    if (!Number.isInteger(duration) || duration < 1 || duration > 60) fail()
    const end = Date.now() + duration * 1000
    do { const messages = await channel.inbox(); if (messages.length) { write({ messages }); return }; await wait(500) } while (Date.now() < end)
    write({ messages: [] }); return
  }
  if (cmd === 'command') { write(await execute(channel, parseCommand(await input()), f)); return }
  if (cmd === 'config' || cmd === 'policy') {
    const { policy } = loadChannelPolicy(channel.root)
    if (cmd === 'config' && arg === 'import') {
      const incoming = read(f.file)
      validateChannelPolicy(incoming)
      Object.assign(policy, incoming)
    } else if (cmd === 'policy' && ['grant', 'revoke'].includes(arg)) {
      const [category, name] = [extra, p[3]], { registry } = loadChannelPolicy(channel.root)
      const key = category === 'type' ? 'types' : category === 'action' ? 'actions' : fail()
      if (!name || (key === 'types' ? !registry.schemas.has(name) : !['tool.echo', 'review.python', 'task.cancel'].includes(name))) fail()
      policy[key] = [...new Set(arg === 'grant' ? [...policy[key], name] : policy[key].filter(x => x !== name))].sort()
    } else if (!['show', 'list'].includes(arg)) fail()
    if (arg === 'import' || ['grant', 'revoke'].includes(arg)) {
      validateChannelPolicy(policy)
      const temp = join(channel.root, 'channel.tmp-' + randomBytes(8).toString('hex'))
      writeFileSync(temp, JSON.stringify(policy), { flag: 'wx', mode: 0o600 }); renameSync(temp, join(channel.root, 'commands.json'))
    }
    write(policy); return
  }
  fail()
}
main().catch(() => { console.error('Latch channel failed. Check local configuration and permissions.'); process.exitCode = 1 })
