#!/usr/bin/env node
/** Scoped capability handoff demo (Node). Same semantics as run_demo.py. */
import { pathToFileURL, fileURLToPath } from 'node:url'
import path from 'node:path'

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const { Identity, InviteError, PeerServer, PeerClient } = await import(
  pathToFileURL(path.join(root, 'packages/node/src/index.js')).href
)

const operator = Identity.generate()
const agent = Identity.generate()
const server = new PeerServer(operator, { host: '127.0.0.1', port: 0, encrypted: true })
const [host, port] = await server.start()
try {
  const token = server.invite({
    advertiseHost: '127.0.0.1',
    scopes: ['tool.echo'],
    ttlSeconds: 120,
    subjectPeerId: agent.peerId,
  })
  console.log(
    JSON.stringify(
      {
        operator_peer_id: operator.peerId.slice(0, 16) + '…',
        agent_peer_id: agent.peerId.slice(0, 16) + '…',
        listen: `${host}:${port}`,
        scopes: ['tool.echo'],
        ttl_seconds: 120,
        transport: 'tls1.3',
      },
      null,
      2,
    ),
  )

  const client = new PeerClient(agent, { encrypted: true })
  const allowed = await client.ask(token, { task: 'tool.echo', args: { msg: 'handoff-ok' } })
  console.log('ALLOW tool.echo →', JSON.stringify(allowed.payload, null, 2))
  const okAllow = allowed.type === 'task.result' && allowed.payload?.echo?.msg === 'handoff-ok'

  let deniedSession = false
  try {
    await client.ask(token, { task: 'get_session_summary' })
  } catch (e) {
    deniedSession = e instanceof InviteError && String(e.message).startsWith('scope_not_granted:')
    console.log('DENY get_session_summary →', e.message)
  }

  let deniedWrite = false
  try {
    await client.ask(token, { task: 'tool.write' })
  } catch (e) {
    deniedWrite = e instanceof InviteError && e.message === 'unknown_task'
    console.log('DENY tool.write →', e.message)
  }

  const sess = client.session(token)
  await sess.open()
  let okSession = false
  try {
    const a = await sess.ask('tool.echo', { args: { n: 1 } })
    const b = await sess.ask('tool.echo', { args: { n: 2 } })
    okSession = a.type === 'task.result' && b.type === 'task.result' && a.payload?.echo?.n === 1 && b.payload?.echo?.n === 2
    console.log('SESSION multi-task →', okSession ? 'ok' : 'fail')
  } finally {
    await sess.close()
  }

  const ok = okAllow && deniedSession && deniedWrite && okSession
  console.log(ok ? 'SCOPED_HANDOFF_OK' : 'SCOPED_HANDOFF_FAIL')
  process.exitCode = ok ? 0 : 1
} finally {
  await server.stop()
}
