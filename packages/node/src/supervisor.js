import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { processAlive, processStart } from './process-liveness.js'

const now = () => Math.floor(Date.now() / 1000)
const one = (db, sql, ...args) => db.prepare(sql).get(...args)
const run = (db, sql, ...args) => db.prepare(sql).run(...args)
const token = () => randomBytes(16).toString('hex')

export async function supervise(channel, cli, { signal } = {}) {
  const owner = token()
  const acquired = channel.db(db => {
    db.exec('BEGIN IMMEDIATE')
    try {
      const previous = one(db, 'SELECT until,pid,started FROM supervisor')
      if (previous.until > now() && (previous.pid == null || processAlive(previous.pid, previous.started))) {
        db.exec('COMMIT'); return false
      }
      run(db, 'UPDATE supervisor SET token=?,until=?,pid=?,started=?', owner, now() + 20, process.pid, processStart(process.pid))
      db.exec('COMMIT'); return true
    } catch (error) { db.exec('ROLLBACK'); throw error }
  })
  if (!acquired) return
  let child = null, childToken = null, started = 0
  async function terminate() {
    if (!child || child.exitCode !== null || child.signalCode !== null) return
    child.kill()
    for (let i = 0; i < 50 && child.exitCode === null && child.signalCode === null; i++) await sleep(100)
    if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL')
  }
  try {
    for (;;) {
      if (signal?.aborted) return
      const state = channel.db(db => {
        if (!run(db, 'UPDATE supervisor SET until=? WHERE token=?', now() + 20, owner).changes) return null
        let listener = one(db, 'SELECT token,until,pid,started FROM listener')
        if (!child && listener.token && listener.pid && !processAlive(listener.pid, listener.started)) {
          run(db, 'UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?', listener.token)
          listener = one(db, 'SELECT token,until,pid,started FROM listener')
        }
        return { ...one(db, 'SELECT desired,deadline FROM state'), listener }
      })
      if (!state || !state.desired) return
      if (state.deadline <= now()) {
        channel.db(db => run(db, 'UPDATE state SET desired=0,heartbeat=0 WHERE deadline<=?', now()))
        return
      }
      const exited = child && (child.exitCode !== null || child.signalCode !== null)
      const stale = child && ((now() - started > 120 && state.listener.token === childToken && state.listener.until <= now()) ||
        (now() - started > 20 && state.listener.token !== childToken))
      if (exited || stale) {
        await terminate()
        channel.db(db => run(db, 'UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?', childToken))
        child = null; childToken = null
      }
      if (!child && state.listener.until <= now()) {
        childToken = token()
        child = spawn(process.execPath, [cli, '--state', channel.root, '_listen'], {
          env: { ...process.env, LATCH_LISTENER_TOKEN: childToken }, stdio: 'ignore', windowsHide: true })
        // A spawn error has no exitCode. Mark it as exited for the next pass.
        child.on('error', () => { child?.kill(); if (child) child.failed = true })
        started = now()
        channel.db(db => run(db, 'UPDATE supervisor SET restarts=restarts+CASE WHEN child_pid IS NULL THEN 0 ELSE 1 END,child_pid=? WHERE token=?',
          child.pid ?? -1, owner))
      }
      if (child?.failed) { child = null; childToken = null }
      await sleep(2000)
    }
  } finally {
    await terminate()
    channel.db(db => {
      if (childToken) run(db, 'UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?', childToken)
      run(db, 'UPDATE supervisor SET token=NULL,until=0,child_pid=NULL,pid=NULL,started=NULL WHERE token=?', owner)
    })
  }
}
