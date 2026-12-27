/** Durable task runtime interoperable with Python's TaskStore. */
import { createHash, randomBytes } from 'node:crypto'
import { closeSync, lstatSync, openSync } from 'node:fs'
import { setTimeout as sleep } from 'node:timers/promises'
import { DatabaseSync } from 'node:sqlite'
import { createMailDescriptor, verifyMailDescriptor, openMail, sealMail } from './secure-mail.js'
import { prepareTask, readTask, prepareResult, readResult, prepareResultReceipt } from './tasks.js'
import { readTaskStatus } from './task-status.js'
import { bindLocalKey, requireLocalKey, keyTag, encryptBytes, decryptBytes } from './local-key.js'

function canonical(value) {
  function sort(x) {
    if (Array.isArray(x)) return x.map(sort)
    if (x && typeof x === 'object') return Object.fromEntries(Object.keys(x).sort().map(k => [k, sort(x[k])]))
    return x
  }
  return JSON.stringify(sort(value)).replace(/[\u007f-\uffff]/g,
    c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))
}
const digest = x => createHash('sha256').update(canonical(x), 'ascii').digest('hex')
const now = () => Math.floor(Date.now() / 1000)
const peerId = x => typeof x === 'string' && x.length === 64 && /^[0-9a-f]+$/.test(x)
const json = JSON.parse
const hex = n => randomBytes(n).toString('hex')
function requireActive(db, peer, desc = null) {
  if (!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='latch_trust_peers'").get()) return
  const row = db.prepare('SELECT fingerprint,state FROM latch_trust_peers WHERE peer=?').get(peer)
  if (!row || row.state !== 'active' || (desc && row.fingerprint !== digest(desc))) throw new Error('peer not active')
}
function encryptResult(result, box, owner, id) {
  return encryptBytes(Buffer.from(canonical(result), 'ascii'), box, owner, id)
}
function transaction(db, fn) {
  db.exec('BEGIN IMMEDIATE')
  try {
    const result = fn()
    db.exec('COMMIT')
    return result
  } catch (e) {
    if (db.isTransaction) db.exec('ROLLBACK')
    throw e
  }
}
export class TaskFailure extends Error {
  constructor(code) {
    if (!['invalid_arguments', 'not_found', 'conflict'].includes(code)) throw new Error('invalid failure code')
    super(code)
    this.code = code
  }
}
export class TaskStore {
  constructor(path, owner) {
    if (!peerId(owner)) throw new Error('invalid owner')
    this.path = path
    this.owner = owner
    try { closeSync(openSync(path, 'wx', 0o600)) }
    catch (e) { if (e.code !== 'EEXIST') throw e }
    const stat = lstatSync(path)
    if (!stat.isFile() || (process.platform !== 'win32' && (stat.mode & 0o077))) throw new Error('unsafe database')
    this.withDb(db => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS latch_task_owner (
          singleton INTEGER PRIMARY KEY CHECK(singleton=1), peer TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS latch_task_jobs (
          id TEXT PRIMARY KEY, peer TEXT NOT NULL, request TEXT NOT NULL,
          state TEXT NOT NULL, result_id TEXT, result_digest TEXT, result BLOB, receipt TEXT,
          expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS latch_task_runs (
          sender TEXT, id TEXT, digest TEXT NOT NULL, result_id TEXT NOT NULL,
          expires INTEGER NOT NULL, PRIMARY KEY(sender,id));
        CREATE TABLE IF NOT EXISTS latch_task_wire (
          id TEXT PRIMARY KEY, kind TEXT NOT NULL, task TEXT NOT NULL, peer TEXT NOT NULL,
          origin TEXT NOT NULL, topic TEXT NOT NULL, envelope TEXT NOT NULL,
          expires INTEGER NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
          next_at INTEGER NOT NULL, lease TEXT, lease_until INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS latch_task_due ON latch_task_wire(origin,topic,state,next_at);
        CREATE TABLE IF NOT EXISTS latch_task_seen (id TEXT PRIMARY KEY, expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS latch_task_cancellations (
          sender TEXT NOT NULL, id TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(sender,id));
        CREATE TABLE IF NOT EXISTS latch_task_local_key (
          singleton INTEGER PRIMARY KEY CHECK(singleton=1), key_tag TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS latch_task_key_history (key_tag TEXT PRIMARY KEY);
      `)
      transaction(db, () => {
        db.prepare('INSERT OR IGNORE INTO latch_task_owner VALUES (1,?)').run(owner)
        if (db.prepare('SELECT peer FROM latch_task_owner WHERE singleton=1').get().peer !== owner)
          throw new Error('task store owner mismatch')
      })
    })
  }
  withDb(fn) {
    const db = new DatabaseSync(this.path)
    try {
      db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL')
      return fn(db)
    } finally { db.close() }
  }
  queue(db, transport, topic, envelope, kind, task, peer, deadline) {
    transport.url(topic)
    const encoded = canonical(envelope)
    if (Buffer.byteLength(encoded) > 4096) throw new Error('envelope exceeds ntfy limit')
    const existing = db.prepare('SELECT envelope,origin,topic FROM latch_task_wire WHERE id=?').get(envelope.id)
    if (existing) {
      if (existing.envelope !== encoded || existing.origin !== transport.origin || existing.topic !== topic)
        throw new Error('conflicting wire ID')
      return
    }
    if (db.prepare('SELECT COUNT(*) AS n FROM latch_task_wire').get().n >= 100000) throw new Error('queue capacity')
    db.prepare(`INSERT INTO latch_task_wire(id,kind,task,peer,origin,topic,envelope,expires,state,next_at)
      VALUES (?,?,?,?,?,?,?,?,'pending',?)`).run(envelope.id, kind, task, peer, transport.origin, topic,
      encoded, Math.min(deadline, envelope.expires), now())
  }
  status(id, identity, box) { return readTaskStatus(this.path, id, identity, box) }
  bindLocalKey(box) {
    this.withDb(db => transaction(db, () => bindLocalKey(db, box, this.owner)))
  }
  rotateLocalKey(identity, oldBox, newBox) {
    if (identity.peerId !== this.owner || keyTag(oldBox, this.owner) === keyTag(newBox, this.owner))
      throw new Error('invalid local key rotation')
    this.withDb(db => transaction(db, () => {
      requireLocalKey(db, oldBox, this.owner)
      const tag = keyTag(newBox, this.owner)
      if (db.prepare('SELECT 1 FROM latch_task_key_history WHERE key_tag=?').get(tag)) throw new Error('local key already used')
      const update = db.prepare('UPDATE latch_task_jobs SET result=? WHERE id=?')
      const select = db.prepare('SELECT id,result FROM latch_task_jobs WHERE result IS NOT NULL AND id>? ORDER BY id LIMIT 100')
      let last = ''
      for (;;) {
        const rows = select.all(last)
        if (!rows.length) break
        for (const row of rows) {
          const plain = decryptBytes(row.result, oldBox, this.owner, row.id)
          update.run(encryptBytes(plain, newBox, this.owner, row.id), row.id)
        }
        last = rows.at(-1).id
      }
      db.prepare('UPDATE latch_task_local_key SET key_tag=? WHERE singleton=1').run(tag)
      db.prepare('INSERT INTO latch_task_key_history VALUES (?)').run(tag)
    }))
  }
  resume(id) {
    return this.withDb(db => db.prepare(`UPDATE latch_task_wire SET state='pending',attempts=0,next_at=?,
      lease=NULL,lease_until=0 WHERE id=? AND state='exhausted' AND expires>?`).run(now(), id, now()).changes === 1)
  }
  deliveries() {
    return this.withDb(db => db.prepare('SELECT id,kind,task,state,attempts,expires FROM latch_task_wire ORDER BY next_at').all())
  }
  prune({ retention = 604800 } = {}) {
    if (!Number.isSafeInteger(retention) || retention < 0) throw new Error('invalid retention')
    this.withDb(db => transaction(db, () => {
      for (const table of ['latch_task_jobs', 'latch_task_runs', 'latch_task_wire', 'latch_task_seen', 'latch_task_cancellations'])
        db.prepare('DELETE FROM ' + table + ' WHERE expires<?').run(now() - retention)
    }))
  }
}

export class TrustStore {
  constructor(store) {
    this.store = store
    store.withDb(db => transaction(db, () => {
      if (db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='latch_trust_peers'").get()) return
      db.exec(`CREATE TABLE latch_trust_peers (peer TEXT PRIMARY KEY, descriptor TEXT NOT NULL,
        fingerprint TEXT NOT NULL, state TEXT NOT NULL, revision INTEGER NOT NULL);
        CREATE TABLE latch_trust_history (peer TEXT, fingerprint TEXT, PRIMARY KEY(peer,fingerprint));
        UPDATE latch_task_wire SET state='blocked',lease=NULL,lease_until=0 WHERE state IN ('pending','exhausted');
        UPDATE latch_task_jobs SET state='blocked' WHERE state='pending';`)
    }))
  }
  approve(desc, expectedPeer) {
    verifyMailDescriptor(desc, expectedPeer)
    const fp = digest(desc)
    return this.store.withDb(db => transaction(db, () => {
      const row = db.prepare('SELECT fingerprint,state FROM latch_trust_peers WHERE peer=?').get(expectedPeer)
      if (row) {
        if (row.state === 'active' && row.fingerprint === fp) return fp
        throw new Error('peer already registered')
      }
      db.prepare("INSERT INTO latch_trust_peers VALUES (?,?,?,'active',1)").run(expectedPeer, canonical(desc), fp)
      db.prepare('INSERT INTO latch_trust_history VALUES (?,?)').run(expectedPeer, fp)
      return fp
    }))
  }
  block(db, peer) {
    db.prepare(`UPDATE latch_task_wire SET state='blocked',lease=NULL,lease_until=0
      WHERE peer=? AND state IN ('pending','exhausted')`).run(peer)
    db.prepare("UPDATE latch_task_jobs SET state='blocked' WHERE peer=? AND state='pending'").run(peer)
  }
  rotate(peer, desc, expectedFingerprint) {
    verifyMailDescriptor(desc, peer)
    const fp = digest(desc)
    return this.store.withDb(db => transaction(db, () => {
      const row = db.prepare('SELECT * FROM latch_trust_peers WHERE peer=?').get(peer)
      if (!row || row.state !== 'active' || row.fingerprint !== expectedFingerprint) throw new Error('peer state changed')
      if (db.prepare('SELECT 1 FROM latch_trust_history WHERE peer=? AND fingerprint=?').get(peer, fp))
        throw new Error('descriptor already used')
      if (json(row.descriptor).encryption_key === desc.encryption_key) throw new Error('encryption key did not change')
      db.prepare('UPDATE latch_trust_peers SET descriptor=?,fingerprint=?,revision=revision+1 WHERE peer=?')
        .run(canonical(desc), fp, peer)
      db.prepare('INSERT INTO latch_trust_history VALUES (?,?)').run(peer, fp)
      this.block(db, peer)
      return fp
    }))
  }
  revoke(peer, expectedFingerprint) {
    this.store.withDb(db => transaction(db, () => {
      const row = db.prepare('SELECT fingerprint,state FROM latch_trust_peers WHERE peer=?').get(peer)
      if (!row || row.state !== 'active' || row.fingerprint !== expectedFingerprint) throw new Error('peer state changed')
      db.prepare("UPDATE latch_trust_peers SET state='revoked',revision=revision+1 WHERE peer=?").run(peer)
      this.block(db, peer)
    }))
  }
  snapshot() {
    return this.store.withDb(db => new Map(db.prepare("SELECT peer,descriptor FROM latch_trust_peers WHERE state='active'")
      .all().map(row => [row.peer, json(row.descriptor)])))
  }
}

export class TaskRuntime {
  constructor(store, transport, topic, identity, box, trusted, grants, handlers,
    { maxAttempts = 20, retrySeconds = 5 } = {}) {
    if (store.owner !== identity.peerId) throw new Error('task store owner mismatch')
    if (!Number.isInteger(maxAttempts) || maxAttempts < 1 || maxAttempts > 100 ||
        !Number.isInteger(retrySeconds) || retrySeconds < 1 || retrySeconds > 300) throw new Error('invalid retry policy')
    transport.url(topic)
    this.trustStore = trusted instanceof TrustStore ? trusted : null
    if (this.trustStore && this.trustStore.store.path !== store.path) throw new Error('trust store must share task database')
    this.trusted = this.trustStore ? this.trustStore.snapshot() : new Map(trusted instanceof Map ? trusted : Object.entries(trusted))
    for (const [id, desc] of this.trusted) verifyMailDescriptor(desc, id)
    this.grants = new Map([...(grants instanceof Map ? grants : Object.entries(grants))]
      .map(([id, actions]) => [id, new Set(actions)]))
    this.handlers = new Map(handlers instanceof Map ? handlers : Object.entries(handlers))
    Object.assign(this, { store, transport, topic, identity, box, maxAttempts, retrySeconds })
    this.own = createMailDescriptor(identity, box)
    store.bindLocalKey(box)
  }
  peers() { return this.trustStore ? this.trustStore.snapshot() : this.trusted }
  /** Apply a verified cancellation request for the sender's own task. */
  cancelIncoming(peer, taskId) {
    const desc = this.peers().get(peer)
    if (!desc || !this.grants.get(peer)?.has('task.cancel') || typeof taskId !== 'string' ||
      taskId.length !== 36 || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(taskId))
      throw new Error('cancellation denied')
    return this.store.withDb(db => transaction(db, () => {
      requireLocalKey(db, this.box, this.store.owner)
      requireActive(db, peer, desc)
      if (db.prepare('SELECT 1 FROM latch_task_runs WHERE sender=? AND id=?').get(peer, taskId)) return 'completed'
      db.prepare('DELETE FROM latch_task_cancellations WHERE expires<=?').run(now())
      if (db.prepare('SELECT COUNT(*) AS n FROM latch_task_cancellations').get().n >= 100000)
        throw new Error('cancellation capacity')
      db.prepare('INSERT OR IGNORE INTO latch_task_cancellations VALUES (?,?,?)').run(peer, taskId, now() + 86400)
      return 'cancelled'
    }))
  }
  async submit(peer, action, args) {
    const target = this.peers().get(peer)
    if (!target) throw new Error('unknown peer')
    const envelope = await prepareTask(this.identity, target, peer, action, args)
    this.store.withDb(db => transaction(db, () => {
      requireLocalKey(db, this.box, this.store.owner)
      requireActive(db, peer, target)
      if (db.prepare('SELECT COUNT(*) AS n FROM latch_task_jobs').get().n >= 100000) throw new Error('task capacity')
      db.prepare("INSERT INTO latch_task_jobs(id,peer,request,state,expires) VALUES (?,?,?,'pending',?)")
        .run(envelope.id, peer, canonical(envelope), envelope.expires)
      this.store.queue(db, this.transport, this.topic, envelope, 'request', envelope.id, peer, envelope.expires)
    }))
    return envelope.id
  }
  async accept(eventId, envelope) {
    const peer = envelope.sender, desc = this.peers().get(peer)
    if (!desc) throw new Error('unknown peer')
    const payload = json(await openMail(envelope, desc, this.identity, this.box))
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error('invalid task message')
    const event = digest([this.transport.origin, this.topic, eventId, envelope])
    const hash = digest(envelope)
    const seen = this.store.withDb(db => db.prepare('SELECT 1 FROM latch_task_seen WHERE id=?').get(event))
    if (seen) return 'seen'
    let response, task, result, receipt, cancelled = false
    if (payload.type === 'latch.task.v1') {
      task = await readTask(envelope, desc, this.identity, this.box)
      if (!this.grants.get(peer)?.has(task.action) || !this.handlers.has(task.action)) throw new Error('action denied')
      const run = this.store.withDb(db => db.prepare('SELECT digest FROM latch_task_runs WHERE sender=? AND id=?')
        .get(peer, envelope.id))
      if (run && run.digest !== hash) throw new Error('conflicting task ID')
      if (!run) {
        cancelled = !!this.store.withDb(db => db.prepare(
          'SELECT 1 FROM latch_task_cancellations WHERE sender=? AND id=? AND expires>?').get(peer, envelope.id, now()))
        // Handlers are trusted, synchronous, pure functions of the arguments.
        let status = 'completed', value
        try {
          if (cancelled) throw new TaskFailure('conflict')
          value = this.handlers.get(task.action)(task.arguments)
          if (value && typeof value.then === 'function') throw new Error('async handler not supported')
        } catch (e) {
          if (!(e instanceof TaskFailure)) throw e
          status = 'failed'; value = { code: e.code }
        }
        response = await prepareResult(this.identity, desc, task.task_id, status, value)
      }
    } else if (payload.type === 'latch.task.result.v1') {
      const job = this.store.withDb(db => db.prepare('SELECT request FROM latch_task_jobs WHERE id=? AND peer=?')
        .get(payload.task_id, peer))
      if (!job) throw new Error('unknown task')
      const original = json(job.request)
      result = await readResult(envelope, desc, this.identity, this.box, original)
      receipt = await prepareResultReceipt(envelope, desc, this.identity, this.box, original)
    } else if (payload.type !== 'latch.task.receipt.v1') throw new Error('unknown task message')
    return this.store.withDb(db => transaction(db, () => {
      requireLocalKey(db, this.box, this.store.owner)
      requireActive(db, peer, desc)
      db.prepare('DELETE FROM latch_task_seen WHERE expires<=?').run(now())
      if (db.prepare('SELECT 1 FROM latch_task_seen WHERE id=?').get(event)) return 'seen'
      if (db.prepare('SELECT COUNT(*) AS n FROM latch_task_seen').get().n >= 100000) throw new Error('event capacity')
      let outcome
      if (payload.type === 'latch.task.v1') {
        const run = db.prepare('SELECT digest FROM latch_task_runs WHERE sender=? AND id=?').get(peer, envelope.id)
        if (run) {
          if (run.digest !== hash) throw new Error('conflicting task ID')
          outcome = 'duplicate'
        } else {
          if (!response) throw new Error('task state changed')
          const cancellation = db.prepare(
            'SELECT 1 FROM latch_task_cancellations WHERE sender=? AND id=? AND expires>?').get(peer, envelope.id, now())
          if (cancellation && !cancelled) throw new Error('task cancellation changed; retry')
          if (db.prepare('SELECT COUNT(*) AS n FROM latch_task_runs').get().n >= 100000) throw new Error('run capacity')
          this.store.queue(db, this.transport, this.topic, response, 'result', envelope.id, peer, envelope.expires)
          db.prepare('INSERT INTO latch_task_runs VALUES (?,?,?,?,?)')
            .run(peer, envelope.id, hash, response.id, envelope.expires)
          outcome = 'executed'
        }
      } else if (payload.type === 'latch.task.result.v1') {
        const job = db.prepare('SELECT * FROM latch_task_jobs WHERE id=? AND peer=?').get(result.task_id, peer)
        if (!job || job.state === 'blocked') throw new Error('unknown or blocked task')
        if (job.result_id) {
          if (job.result_id !== envelope.id || job.result_digest !== hash) throw new Error('conflicting result')
          db.prepare(`UPDATE latch_task_wire SET state='pending',attempts=0,next_at=?,lease=NULL,lease_until=0
            WHERE id=? AND state='sent' AND expires>?`).run(now(), json(job.receipt).id, now())
          outcome = 'duplicate'
        } else {
          this.store.queue(db, this.transport, this.topic, receipt, 'receipt', result.task_id, peer, job.expires)
          db.prepare('UPDATE latch_task_jobs SET state=?,result_id=?,result_digest=?,result=?,receipt=? WHERE id=?')
            .run(result.status, envelope.id, hash, encryptResult(result, this.box, this.store.owner, result.task_id),
              canonical(receipt), result.task_id)
          db.prepare("UPDATE latch_task_wire SET state='done',lease=NULL WHERE id=?").run(result.task_id)
          outcome = 'result'
        }
      } else {
        if (Object.keys(payload).length !== 3 || typeof payload.task_id !== 'string') throw new Error('invalid receipt')
        const run = db.prepare('SELECT result_id FROM latch_task_runs WHERE sender=? AND id=?').get(peer, payload.task_id)
        if (!run || run.result_id !== payload.result_id) throw new Error('unknown result')
        db.prepare("UPDATE latch_task_wire SET state='done',lease=NULL WHERE id=?").run(run.result_id)
        outcome = 'receipt'
      }
      db.prepare('INSERT INTO latch_task_seen VALUES (?,?)').run(event, envelope.expires)
      return outcome
    }))
  }
  async dispatch({ limit = 20 } = {}) {
    if (!Number.isInteger(limit) || limit < 1 || limit > 100) throw new Error('invalid dispatch limit')
    const stats = { published: 0, retry: 0, exhausted: 0 }
    for (let i = 0; i < limit; i++) {
      const token = hex(16), t = now()
      const row = this.store.withDb(db => transaction(db, () => {
        requireLocalKey(db, this.box, this.store.owner)
        db.prepare(`UPDATE latch_task_wire SET state='expired',lease=NULL WHERE origin=? AND topic=?
          AND state IN ('pending','exhausted') AND expires<=?`).run(this.transport.origin, this.topic, t)
        db.prepare(`UPDATE latch_task_wire SET state='exhausted',lease=NULL WHERE origin=? AND topic=?
          AND state='pending' AND attempts>=? AND lease_until<=?`).run(this.transport.origin, this.topic, this.maxAttempts, t)
        const item = db.prepare(`SELECT * FROM latch_task_wire WHERE origin=? AND topic=? AND state='pending'
          AND next_at<=? AND lease_until<=? ORDER BY next_at,id LIMIT 1`).get(this.transport.origin, this.topic, t, t)
        if (item) {
          try { requireActive(db, item.peer) }
          catch {
            db.prepare("UPDATE latch_task_wire SET state='blocked',lease=NULL,lease_until=0 WHERE id=?").run(item.id)
            return { blocked: true }
          }
        }
        if (item) db.prepare('UPDATE latch_task_wire SET attempts=attempts+1,lease=?,lease_until=? WHERE id=?')
          .run(token, t + 30, item.id)
        return item
      }))
      if (!row) break
      if (row.blocked) continue
      let published = false, permanent = false
      try { await this.transport.publish(this.topic, json(row.envelope), this.own); published = true }
      catch (e) { permanent = e.status >= 400 && e.status < 500 && ![408, 429].includes(e.status) }
      const attempt = row.attempts + 1
      const state = published && row.kind === 'receipt' ? 'sent' :
        permanent || attempt >= this.maxAttempts ? 'exhausted' : 'pending'
      const base = Math.min(300, this.retrySeconds * 2 ** Math.min(attempt - 1, 10))
      const delay = Math.max(1, base - Number(randomBytes(4).readUInt32BE() % (Math.floor(base / 4) + 1)))
      this.store.withDb(db => db.prepare(`UPDATE latch_task_wire SET state=?,next_at=?,lease=NULL,lease_until=0
        WHERE id=? AND lease=? AND state='pending'`).run(state, now() + delay, row.id, token))
      stats[published ? 'published' : state === 'exhausted' ? 'exhausted' : 'retry']++
    }
    return stats
  }
  async tick() {
    const stats = { executed: 0, duplicate: 0, result: 0, receipt: 0, seen: 0, rejected: 0 }
    for (const { eventId, envelope } of await this.transport.readEvents(this.topic, this.identity.peerId, this.peers())) {
      try { stats[await this.accept(eventId, envelope)]++ } catch { stats.rejected++ }
    }
    stats.dispatch = await this.dispatch()
    return stats
  }
  async run(signal, { interval = 5 } = {}) {
    if (!Number.isFinite(interval) || interval < 0.1 || interval > 300) throw new Error('invalid interval')
    while (!signal.aborted) {
      let delay = interval
      try { this.lastStats = await this.tick(); this.lastError = null }
      catch (e) { this.lastError = e.name; delay = Math.max(delay, e.retryAfter || 0) }
      try { await sleep(delay * 1000, undefined, { signal }) }
      catch (e) { if (e.name !== 'AbortError') throw e }
    }
  }
}
