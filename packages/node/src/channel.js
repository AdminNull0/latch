/** Durable paired channel. The SQLite and state-file formats match Python. */
import { DatabaseSync } from 'node:sqlite'
import { closeSync, lstatSync, openSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { createPrivateKey, randomBytes } from 'node:crypto'
import { setTimeout as sleep } from 'node:timers/promises'
import { Identity } from './identity.js'
import { createMailDescriptor, verifyMailDescriptor, verifyMailEnvelope, sealMail, openMail } from './secure-mail.js'
import { NtfyTransport } from './ntfy.js'
import { AdaptiveTransport } from './adaptive.js'
import { parseCommandJson } from './commands.js'
import { loadChannelPolicy, advertisement, validateAdvertisement, COMMANDS, TASKS, TEXT } from './channel-policy.js'
import { TaskStore, TaskRuntime } from './task-runtime.js'
import { processAlive, processStart } from './process-liveness.js'

const now = () => Math.floor(Date.now() / 1000)
const read = path => JSON.parse(readFileSync(path, 'utf8'))
const uuid = x => typeof x === 'string' && x.length === 36 &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(x)
const requireValid = ok => { if (!ok) throw new Error('invalid channel operation') }
const json = JSON.stringify
const sorted = x => Array.isArray(x) ? x.map(sorted) : x && typeof x === 'object'
  ? Object.fromEntries(Object.keys(x).sort().map(k => [k, sorted(x[k])])) : x
const stable = x => json(sorted(x))
const one = (db, sql, ...args) => db.prepare(sql).get(...args)
const run = (db, sql, ...args) => db.prepare(sql).run(...args)
function transaction(db, fn) {
  db.exec('BEGIN IMMEDIATE')
  try { const result = fn(); db.exec('COMMIT'); return result }
  catch (error) { db.exec('ROLLBACK'); throw error }
}
function privateFile(path) {
  try { closeSync(openSync(path, 'wx', 0o600)) } catch (e) { if (e.code !== 'EEXIST') throw e }
  const stat = lstatSync(path)
  requireValid(stat.isFile() && (process.platform === 'win32' || !(stat.mode & 0o077)))
}
function loadBox(path) {
  const raw = read(path).private_key
  requireValid(typeof raw === 'string' && raw.length === 64 && /^[0-9a-f]+$/.test(raw))
  return createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'),
    Buffer.from(raw, 'hex')]), format: 'der', type: 'pkcs8' })
}
const schema = [
  'CREATE TABLE IF NOT EXISTS state(singleton INTEGER PRIMARY KEY CHECK(singleton=1),session TEXT NOT NULL,owner TEXT NOT NULL,desired INTEGER NOT NULL DEFAULT 0,deadline INTEGER NOT NULL DEFAULT 0,heartbeat INTEGER NOT NULL DEFAULT 0,remote INTEGER NOT NULL DEFAULT 0,opened INTEGER NOT NULL DEFAULT 0,accept_after INTEGER NOT NULL DEFAULT 0)',
  'CREATE TABLE IF NOT EXISTS outgoing(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,due INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,acked INTEGER NOT NULL DEFAULT 0,control INTEGER NOT NULL DEFAULT 0,kind TEXT)',
  'CREATE TABLE IF NOT EXISTS incoming(id TEXT PRIMARY KEY,envelope TEXT NOT NULL,seen INTEGER NOT NULL DEFAULT 0)',
  'CREATE TABLE IF NOT EXISTS inbox_claims(id TEXT PRIMARY KEY,token TEXT NOT NULL,until INTEGER NOT NULL)',
  'CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY,expires INTEGER NOT NULL)',
  'CREATE TABLE IF NOT EXISTS listener(singleton INTEGER PRIMARY KEY CHECK(singleton=1),token TEXT,until INTEGER NOT NULL DEFAULT 0,error TEXT)',
  'INSERT OR IGNORE INTO listener(singleton) VALUES(1)',
  'CREATE TABLE IF NOT EXISTS ack_queue(reply TEXT PRIMARY KEY,outgoing_id TEXT NOT NULL,queued INTEGER NOT NULL)',
  'CREATE TABLE IF NOT EXISTS supervisor(singleton INTEGER PRIMARY KEY CHECK(singleton=1),token TEXT,until INTEGER NOT NULL DEFAULT 0,child_pid INTEGER,restarts INTEGER NOT NULL DEFAULT 0)',
  'INSERT OR IGNORE INTO supervisor(singleton) VALUES(1)',
  'CREATE TABLE IF NOT EXISTS delivery_retries(id TEXT PRIMARY KEY, count INTEGER NOT NULL, last INTEGER NOT NULL)',
  "CREATE TABLE IF NOT EXISTS capabilities(singleton INTEGER PRIMARY KEY CHECK(singleton=1),features TEXT NOT NULL)",
  "INSERT OR IGNORE INTO capabilities VALUES(1,'[]')",
  "CREATE TABLE IF NOT EXISTS negotiation(singleton INTEGER PRIMARY KEY CHECK(singleton=1),revision INTEGER NOT NULL DEFAULT 0,remote_revision INTEGER NOT NULL DEFAULT 0,advertised TEXT NOT NULL DEFAULT '',remote_types TEXT NOT NULL DEFAULT '{}',legacy INTEGER NOT NULL DEFAULT 0)",
  'INSERT OR IGNORE INTO negotiation(singleton) VALUES(1)',
].join(';')

export class Channel {
  constructor(directory, { transport, handlers = {}, production = false } = {}) {
    this.root = resolve(directory)
    if (production || process.env.LATCH_PRODUCTION === '1') {
      requireValid(transport == null && lstatExists(join(this.root, 'routes.json')) &&
        lstatExists(join(this.root, 'privacy.json')))
    }
    this.identity = Identity.load(join(this.root, 'identity.json'))
    this.box = loadBox(join(this.root, 'box.json'))
    this.public = createMailDescriptor(this.identity, this.box)
    this.config = read(join(this.root, 'channel.json'))
    requireValid(uuid(this.config.session) && typeof this.config.label === 'string' &&
      Buffer.byteLength(this.config.label) >= 1 && Buffer.byteLength(this.config.label) <= 80)
    this.session = this.config.session
    this.peer = verifyMailDescriptor(read(join(this.root, 'peer.json')), this.config.peer_id)
    requireValid(!lstatExists(join(this.root, 'privacy.json')) ||
      (lstatExists(join(this.root, 'routes.json')) && transport == null))
    this.transport = transport ?? (lstatExists(join(this.root, 'routes.json'))
      ? new AdaptiveTransport(this.root) : new NtfyTransport())
    this.transport.url(this.config.topic)
    this.handlers = handlers
    this.dbpath = join(this.root, 'channel.sqlite')
    privateFile(this.dbpath)
    this.db(db => {
      db.exec(schema)
      transaction(db, () => {
        if (!db.prepare('PRAGMA table_info(outgoing)').all().some(c => c.name === 'kind'))
          db.exec('ALTER TABLE outgoing ADD COLUMN kind TEXT')
        for (const table of ['listener', 'supervisor']) {
          const columns = db.prepare('PRAGMA table_info(' + table + ')').all().map(c => c.name)
          if (!columns.includes('pid'))
            db.exec('ALTER TABLE ' + table + ' ADD COLUMN pid INTEGER')
          if (!columns.includes('started'))
            db.exec('ALTER TABLE ' + table + ' ADD COLUMN started TEXT')
        }
        run(db, 'INSERT OR IGNORE INTO state(singleton,session,owner) VALUES(1,?,?)', this.session, this.identity.peerId)
        const row = one(db, 'SELECT session,owner FROM state')
        requireValid(row.session === this.session && row.owner === this.identity.peerId)
      })
    })
  }
  db(fn) {
    const db = new DatabaseSync(this.dbpath)
    try { db.exec('PRAGMA busy_timeout=10000; PRAGMA synchronous=FULL'); return fn(db) }
    finally { db.close() }
  }
  async prepare(kind, body = null, reply = null) {
    const packet = { v: 1, session: this.session, kind, label: this.config.label, body, reply }
    const env = await sealMail(this.identity, this.peer, this.peer.peer_id, json(packet))
    requireValid(Buffer.byteLength(json(env)) <= 4096)
    return env
  }
  put(db, env, kind) {
    run(db, 'INSERT OR IGNORE INTO outgoing(id,envelope,due,acked,control,kind) VALUES(?,?,?,?,?,?)',
      env.id, json(env), now(), +(kind === 'ack'), +(kind === 'ack'), kind)
  }
  putAck(db, env, reply) {
    const row = one(db, 'SELECT q.queued,o.attempts FROM ack_queue q LEFT JOIN outgoing o ON o.id=q.outgoing_id WHERE q.reply=?', reply)
    if (row && (row.queued > now() - 15 || (row.attempts != null && row.attempts < 12))) return
    this.put(db, env, 'ack')
    run(db, 'INSERT OR REPLACE INTO ack_queue VALUES(?,?,?)', reply, env.id, now())
    run(db, 'DELETE FROM ack_queue WHERE queued<?', now() - 86400)
  }
  async prepareAdvertisement(reply = null) {
    const { policy, registry } = loadChannelPolicy(this.root)
    const data = this.db(db => transaction(db, () => {
      const row = one(db, 'SELECT * FROM negotiation')
      const revision = row.revision + 1
      requireValid(Number.isSafeInteger(revision))
      run(db, 'UPDATE negotiation SET revision=?', revision)
      return { body: advertisement(registry, policy, !!row.legacy, true), revision }
    }))
    return { env: await this.prepare('open', { ...data.body, revision: data.revision }, reply), ...data }
  }
  putAdvertisement(db, ad) {
    this.put(db, ad.env, 'open')
    const row = one(db, 'SELECT revision FROM negotiation')
    if (row.revision === ad.revision) run(db, 'UPDATE negotiation SET advertised=?', stable(ad.body))
  }
  async start(seconds = 3600) {
    requireValid(Number.isInteger(seconds) && seconds >= 60 && seconds <= 86400)
    const started = this.db(db => transaction(db, () => {
      const row = one(db, 'SELECT * FROM state'), t = now()
      if (row.desired === 1 && row.deadline > t) return false
      run(db, 'UPDATE outgoing SET acked=2 WHERE acked=0')
      run(db, 'UPDATE state SET desired=1,deadline=?,remote=0,opened=?,accept_after=?', t + seconds, t, row.opened ? t : 0)
      run(db, "UPDATE capabilities SET features='[]'")
      run(db, "UPDATE negotiation SET advertised=''")
      return true
    }))
    if (!started) return false
    const ad = await this.prepareAdvertisement()
    this.db(db => transaction(db, () => { if (one(db, 'SELECT desired FROM state').desired === 1) this.putAdvertisement(db, ad) }))
    return true
  }
  requireOpen(db) {
    const state = one(db, 'SELECT desired,deadline FROM state')
    requireValid(state.desired === 1 && state.deadline > now())
    const features = JSON.parse(one(db, 'SELECT features FROM capabilities').features)
    requireValid(features.includes(COMMANDS))
    return features
  }
  async sendTyped(value, { allowSensitive = false, allowCancel = false } = {}) {
    requireValid(!lstatExists(join(this.root, 'ratchet-required')))
    const { policy, registry } = loadChannelPolicy(this.root)
    registry.validate(value)
    requireValid(policy.types.includes(value.type) &&
      (value.type !== 'latch.secret_ref.v1' || allowSensitive === true) &&
      (value.type !== 'latch.cancel.v1' || allowCancel === true))
    const env = await this.prepare('typed', value)
    this.db(db => transaction(db, () => {
      this.requireOpen(db)
      const remote = JSON.parse(one(db, 'SELECT remote_types FROM negotiation').remote_types)
      requireValid(remote[value.type] === registry.fingerprints([value.type])[value.type])
      requireValid(one(db, 'SELECT COUNT(*) AS n FROM outgoing WHERE acked=0').n < 1000)
      this.put(db, env, 'typed')
    }))
    return env.id
  }
  send(text) { return this.sendTyped({ type: 'latch.message.v1', body: { text } }) }
  sendContext(label, text, revision) {
    return this.sendTyped({ type: 'latch.context.v1', body: { label, text, ...(revision === undefined ? {} : { revision }) } })
  }
  sendSecretRef(reference, { authorized = false } = {}) {
    return this.sendTyped({ type: 'latch.secret_ref.v1', body: { reference } }, { allowSensitive: authorized })
  }
  requestCancel(taskId, { authorized = false } = {}) {
    return this.sendTyped({ type: 'latch.cancel.v1', body: { task_id: taskId } }, { allowCancel: authorized })
  }
  setLegacy(enabled) {
    requireValid(typeof enabled === 'boolean')
    this.db(db => run(db, 'UPDATE negotiation SET legacy=?', +enabled))
  }
  async sendLegacy(text) {
    requireValid(!lstatExists(join(this.root, 'ratchet-required')))
    requireValid(typeof text === 'string' && Buffer.byteLength(text) >= 1 && Buffer.byteLength(text) <= 2000)
    const env = await this.prepare('message', text)
    this.db(db => transaction(db, () => {
      requireValid(this.requireOpen(db).includes(TEXT) && one(db, 'SELECT legacy FROM negotiation').legacy === 1)
      requireValid(one(db, 'SELECT COUNT(*) AS n FROM outgoing WHERE acked=0').n < 1000)
      this.put(db, env, 'message')
    }))
    return env.id
  }
  taskRuntime() {
    const { policy } = loadChannelPolicy(this.root)
    return new TaskRuntime(new TaskStore(join(this.root, 'tasks.sqlite'), this.identity.peerId),
      this.transport, this.config.topic, this.identity, this.box, new Map([[this.peer.peer_id, this.peer]]),
      new Map([[this.peer.peer_id, policy.actions]]), { 'tool.echo': args => args, ...this.handlers })
  }
  async submitTask(action, args, { authorized = false } = {}) {
    requireValid(!lstatExists(join(this.root, 'ratchet-required')))
    requireValid(authorized === true)
    this.db(db => requireValid(this.requireOpen(db).includes(TASKS)))
    return this.taskRuntime().submit(this.peer.peer_id, action, args)
  }
  cancelDeliveries() {
    const path = join(this.root, 'tasks.sqlite')
    try { lstatSync(path) } catch (e) { if (e.code === 'ENOENT') return; throw e }
    const db = new DatabaseSync(path)
    try {
      db.exec('PRAGMA busy_timeout=10000')
      transaction(db, () => {
        db.exec("UPDATE latch_task_wire SET state='blocked',lease=NULL,lease_until=0 WHERE state='pending'")
        db.exec("UPDATE latch_task_jobs SET state='blocked' WHERE state='pending'")
      })
    } finally { db.close() }
  }
  async close() {
    const env = await this.prepare('close')
    const changed = this.db(db => transaction(db, () => {
      if (one(db, 'SELECT desired FROM state').desired !== 1) return false
      run(db, 'UPDATE outgoing SET acked=2 WHERE acked=0')
      this.put(db, env, 'close')
      run(db, 'UPDATE state SET desired=2,deadline=?', now() + 60)
      return true
    }))
    if (changed) this.cancelDeliveries()
    return changed
  }
  stop() {
    this.db(db => transaction(db, () => {
      db.exec('UPDATE state SET desired=0,deadline=0,heartbeat=0,remote=0')
      db.exec('UPDATE outgoing SET acked=2 WHERE acked=0; UPDATE outgoing SET attempts=12 WHERE control=1')
      db.exec('UPDATE listener SET token=NULL,until=0,error=NULL,pid=NULL,started=NULL')
    }))
    this.cancelDeliveries()
  }
  retry(id) {
    requireValid(uuid(id))
    return this.db(db => transaction(db, () => {
      const state = one(db, 'SELECT desired,deadline,opened FROM state')
      const row = one(db, 'SELECT * FROM outgoing WHERE id=?', id)
      requireValid(state.desired === 1 && state.deadline > now() && row &&
        row.acked === 0 && !row.control && row.attempts >= 12)
      const env = JSON.parse(row.envelope)
      verifyMailEnvelope(env, this.public)
      requireValid(env.id === id && env.recipient === this.peer.peer_id && env.created >= state.opened)
      const previous = one(db, 'SELECT count FROM delivery_retries WHERE id=?', id)
      requireValid(!previous || previous.count < 3)
      const count = (previous?.count || 0) + 1
      run(db, 'INSERT OR REPLACE INTO delivery_retries VALUES(?,?,?)', id, count, now())
      run(db, 'UPDATE outgoing SET attempts=0,due=? WHERE id=?', now(), id)
      return { id, receipt: 'pending', manual_retries: count }
    }))
  }
  status() {
    return this.db(db => {
      const row = { ...one(db, 'SELECT * FROM state') }, listener = one(db, 'SELECT * FROM listener')
      const negotiation = one(db, 'SELECT * FROM negotiation')
      row.pending = one(db, 'SELECT COUNT(*) AS n FROM outgoing WHERE acked=0').n
      row.exhausted = one(db, 'SELECT COUNT(*) AS n FROM outgoing WHERE acked=0 AND attempts>=12').n
      row.unread = one(db, 'SELECT COUNT(*) AS n FROM incoming WHERE seen=0').n
      row.features = JSON.parse(one(db, 'SELECT features FROM capabilities').features)
      row.remote_types = JSON.parse(negotiation.remote_types)
      row.legacy = !!negotiation.legacy
      row.listener_alive = !!listener.token && listener.until > now() && processAlive(listener.pid, listener.started)
      const supervisor = one(db, 'SELECT until,restarts,pid,started FROM supervisor')
      row.supervisor_alive = supervisor.until > now() && processAlive(supervisor.pid, supervisor.started)
      row.heartbeat_age_seconds = row.heartbeat ? Math.max(0, now() - row.heartbeat) : null
      row.listener_restarts = supervisor.restarts
      row.listener_error = listener.error
      row.state = ['closed', 'open', 'closing'][row.desired]
      if (row.state !== 'closed' && row.deadline <= now()) row.state = 'expired'
      delete row.desired
      return { ...row, label: this.config.label, peer_id: this.peer.peer_id }
    })
  }
  async inbox() {
    requireValid(!lstatExists(join(this.root, 'ratchet-required')))
      const rows = this.db(db => db.prepare('SELECT * FROM incoming WHERE seen=0 AND id NOT IN ' +
        '(SELECT id FROM inbox_claims WHERE until>?) ORDER BY rowid').all(now()))
    const result = []
    for (const row of rows) {
      const env = JSON.parse(row.envelope)
      // Verify at receipt time even when the envelope has since expired.
      const packet = await this.openStored(env)
        const changed = this.db(db => run(db, 'UPDATE incoming SET seen=1 WHERE id=? AND seen=0 AND id NOT IN ' +
          '(SELECT id FROM inbox_claims WHERE until>?)', row.id, now()).changes)
      if (changed) result.push({ id: row.id, label: packet.label,
        ...(packet.kind === 'typed' ? { value: packet.body } : { text: packet.body }) })
    }
    return result
  }

    async claimInbox(seconds = 60, limit = 20) {
      requireValid(!lstatExists(join(this.root, 'ratchet-required')))
      requireValid(Number.isInteger(seconds) && seconds >= 5 && seconds <= 3600 &&
        Number.isInteger(limit) && limit >= 1 && limit <= 100)
      const rows = this.db(db => db.prepare('SELECT * FROM incoming WHERE seen=0 AND id NOT IN ' +
        '(SELECT id FROM inbox_claims WHERE until>?) ORDER BY rowid LIMIT ?').all(now(), limit))
      const decoded = []
      for (const row of rows) decoded.push([row, await this.openStored(JSON.parse(row.envelope))])
      return this.db(db => transaction(db, () => {
        const t = now(), result = []
        run(db, 'DELETE FROM inbox_claims WHERE until<=?', t)
        for (const [row, packet] of decoded) {
          if (!one(db, 'SELECT id FROM incoming WHERE id=? AND seen=0', row.id) ||
            one(db, 'SELECT id FROM inbox_claims WHERE id=?', row.id)) continue
          const token = randomBytes(32).toString('hex'), until = t + seconds
          run(db, 'INSERT INTO inbox_claims VALUES(?,?,?)', row.id, token, until)
          result.push({ id: row.id, token, lease_until: until, label: packet.label,
            ...(packet.kind === 'typed' ? { value: packet.body } : { text: packet.body }) })
        }
        return result
      }))
    }

    completeInbox(id, token) {
      requireValid(uuid(id) && typeof token === 'string' && /^[0-9a-f]{64}$/.test(token))
      return this.db(db => transaction(db, () => {
        const changed = run(db, 'UPDATE incoming SET seen=1 WHERE id=? AND seen=0 AND id IN ' +
          '(SELECT id FROM inbox_claims WHERE id=? AND token=? AND until>?)', id, id, token, now()).changes
        requireValid(changed)
        run(db, 'DELETE FROM inbox_claims WHERE id=?', id)
        return { id, status: 'completed' }
      }))
    }
  async openStored(env) {
    return parseCommandJson(await openMail(env, this.peer, this.identity, this.box, { now: env.created }))
  }
  owns(db, token) { return token == null || one(db, 'SELECT token FROM listener').token === token }
  async tick(token = null) {
    const t = now()
    const active = this.db(db => transaction(db, () => {
      if (!this.owns(db, token)) return false
      const state = one(db, 'SELECT * FROM state')
      if (!state.desired || state.deadline <= t) { run(db, 'UPDATE state SET desired=0,heartbeat=0'); return false }
      run(db, 'UPDATE state SET heartbeat=?', t)
      return true
    }))
    if (!active) return false
    const config = read(join(this.root, 'channel.json'))
    requireValid(config.session === this.session && config.peer_id === this.peer.peer_id &&
      config.topic === this.config.topic && typeof config.label === 'string' && Buffer.byteLength(config.label) <= 80)
    this.config.label = config.label
    const { policy, registry } = loadChannelPolicy(this.root)
    const neg = this.db(db => one(db, 'SELECT * FROM negotiation'))
    if (this.db(db => one(db, 'SELECT desired FROM state').desired) === 1 &&
        stable(advertisement(registry, policy, !!neg.legacy, true)) !== neg.advertised) {
      const ad = await this.prepareAdvertisement()
      this.db(db => transaction(db, () => {
        if (this.owns(db, token) && one(db, 'SELECT desired FROM state').desired === 1) this.putAdvertisement(db, ad)
      }))
    }
    const events = await this.transport.readEvents(this.config.topic, this.identity.peerId, new Map([[this.peer.peer_id, this.peer]]))
    for (const { eventId, envelope: env } of events) {
      if (this.db(db => one(db, 'SELECT 1 FROM events WHERE id=?', eventId + ':' + env.id))) continue
      let p
      try { p = parseCommandJson(await openMail(env, this.peer, this.identity, this.box)) } catch { continue }
      if (lstatExists(join(this.root, 'ratchet-required')) &&
        (['latch.task.v1', 'latch.task.result.v1', 'latch.task.receipt.v1'].includes(p?.type) ||
          ['typed', 'message'].includes(p?.kind))) continue
      if (['latch.task.v1', 'latch.task.result.v1', 'latch.task.receipt.v1'].includes(p?.type)) {
        const accept = this.db(db => {
          const s = one(db, 'SELECT * FROM state')
          return this.owns(db, token) && s.desired === 1 && s.deadline > t && env.created >= s.accept_after &&
            JSON.parse(one(db, 'SELECT features FROM capabilities').features).includes(TASKS)
        })
        if (accept) { try { await this.taskRuntime().accept(eventId, env) } catch { /* Reject unauthorized tasks. */ } }
        continue
      }
      if (!p || Object.keys(p).length !== 6 || p.v !== 1 || p.session !== this.session ||
          typeof p.label !== 'string' || Buffer.byteLength(p.label) < 1 || Buffer.byteLength(p.label) > 80 ||
          !['open', 'close', 'ack', 'typed', 'message'].includes(p.kind)) continue
      try {
        if (p.kind === 'open') { validateAdvertisement(p.body); requireValid(p.reply === null || uuid(p.reply)) }
        else if (p.kind === 'ack') requireValid(uuid(p.reply) && p.body === null)
        else {
          requireValid(p.reply === null)
          if (p.kind === 'typed') { registry.validate(p.body); requireValid(policy.types.includes(p.body.type)) }
          if (p.kind === 'typed' && p.body.type === 'latch.cancel.v1') requireValid(policy.actions.includes('task.cancel'))
          if (p.kind === 'message') requireValid(typeof p.body === 'string' && Buffer.byteLength(p.body) >= 1 && Buffer.byteLength(p.body) <= 2000)
          if (p.kind === 'close') requireValid(p.body === null)
        }
      } catch { continue }
      const ack = p.kind === 'ack' ? null : await this.prepare('ack', null, env.id)
      const respond = p.kind === 'open' && p.reply === null && this.db(db =>
        p.body.revision >= one(db, 'SELECT remote_revision FROM negotiation').remote_revision &&
        !one(db, 'SELECT 1 FROM incoming WHERE id=?', env.id))
      const response = respond ? await this.prepareAdvertisement(env.id) : null
      const accepted = this.db(db => transaction(db, () => {
        const s = one(db, 'SELECT * FROM state'), n = one(db, 'SELECT * FROM negotiation')
        if (!this.owns(db, token) || !s.desired || s.deadline <= t ||
          (p.kind !== 'ack' && env.created < s.accept_after) ||
          (['open', 'typed', 'message'].includes(p.kind) && s.desired !== 1)) return false
        const features = JSON.parse(one(db, 'SELECT features FROM capabilities').features)
        if (p.kind === 'message' && (!n.legacy || !features.includes(TEXT))) return false
        if (p.kind === 'typed' && (!features.includes(COMMANDS) ||
          JSON.parse(n.remote_types)[p.body.type] !== registry.fingerprints([p.body.type])[p.body.type])) return false
        const key = eventId + ':' + env.id
        if (one(db, 'SELECT 1 FROM events WHERE id=?', key)) return false
        run(db, 'DELETE FROM events WHERE expires<=?', t)
        requireValid(one(db, 'SELECT COUNT(*) AS n FROM events').n < 100000)
        run(db, 'INSERT INTO events VALUES(?,?)', key, env.expires)
        if (one(db, 'SELECT 1 FROM incoming WHERE id=?', env.id)) {
          if (ack) this.putAck(db, ack, env.id)
          return false
        }
        if (p.kind === 'typed' && p.body.type === 'latch.cancel.v1') {
          try { this.taskRuntime().cancelIncoming(env.sender, p.body.body.task_id) }
          catch { return false }
        }
        if (p.kind === 'ack') run(db, 'UPDATE outgoing SET acked=1 WHERE id=? AND acked=0', p.reply)
        else {
          this.putAck(db, ack, env.id)
          if (p.kind === 'open' && p.body.revision >= n.remote_revision) {
            run(db, 'UPDATE state SET remote=1')
            run(db, 'UPDATE capabilities SET features=?', json(p.body.features))
            run(db, 'UPDATE negotiation SET remote_revision=?,remote_types=?', p.body.revision, json(p.body.types))
            if (response) this.putAdvertisement(db, response)
          }
          if (p.kind === 'close') {
            run(db, 'UPDATE outgoing SET acked=2 WHERE acked=0')
            this.putAck(db, ack, env.id)
            run(db, 'UPDATE state SET desired=2,deadline=? WHERE desired=1', t + 60)
          }
        }
        run(db, 'INSERT INTO incoming(id,envelope,seen) VALUES(?,?,?)', env.id, json(env), +(!['typed', 'message'].includes(p.kind)))
        return true
      }))
      if (accepted && p.kind === 'close') this.cancelDeliveries()
    }
    if (!lstatExists(join(this.root, 'ratchet-required')) && this.db(db => this.owns(db, token) && one(db, 'SELECT desired FROM state').desired === 1) &&
        lstatExists(join(this.root, 'tasks.sqlite'))) await this.taskRuntime().dispatch()
    const due = this.db(db => [
      ...db.prepare('SELECT * FROM outgoing WHERE control=1 AND attempts<12 AND due<=? ORDER BY due,rowid LIMIT 20').all(t),
      ...db.prepare("SELECT * FROM outgoing WHERE acked=0 AND control=0 AND attempts<12 AND due<=? AND (?=0 OR kind IN ('open','close','ack')) ORDER BY due,rowid LIMIT 20").all(t, +lstatExists(join(this.root, 'ratchet-required')))])
    const adaptive = lstatExists(join(this.root, 'routes.json'))
    let batch = due
    if (adaptive) {
      const controls = due.filter(r => r.control), data = due.filter(r => !r.control)
      batch = []
      for (let i = 0; i < Math.max(controls.length, data.length); i++) {
        if (controls[i]) batch.push(controls[i])
        if (data[i]) batch.push(data[i])
      }
      batch = batch.slice(0, 4)
    }
    const batchStarted = Date.now()
    for (const row of batch) {
      if (lstatExists(join(this.root, 'ratchet-required')) && !['open', 'close', 'ack'].includes(row.kind)) continue
      if (adaptive && Date.now() - batchStarted >= 20000) break
      if (!this.db(db => this.owns(db, token) && one(db, 'SELECT desired FROM state').desired !== 0)) return false
      let success = false
      try { await this.transport.publish(this.config.topic, JSON.parse(row.envelope), this.public); success = true } catch { /* Retry. */ }
      this.db(db => run(db, 'UPDATE outgoing SET attempts=?,due=? WHERE id=?',
        success && row.control ? 12 : row.attempts + 1, now() + Math.min(60, 5 * 2 ** Math.min(row.attempts, 4)), row.id))
    }
    return this.db(db => transaction(db, () => {
      if (!this.owns(db, token)) return false
      if (one(db, 'SELECT desired FROM state').desired === 2 &&
          !one(db, "SELECT 1 FROM outgoing WHERE (acked=0 OR control=1) AND attempts<12 AND (?=0 OR kind IN ('open','close','ack'))", +lstatExists(join(this.root, 'ratchet-required')))) {
        run(db, 'UPDATE state SET desired=0,heartbeat=0'); return false
      }
      return true
    }))
  }
  async run({ interval = 10, signal } = {}) {
    requireValid(Number.isInteger(interval) && interval >= 1 && interval <= 300)
    if (interval === 10 && lstatExists(join(this.root, 'routes.json'))) interval = 5
    const token = /^[0-9a-f]{32}$/.test(process.env.LATCH_LISTENER_TOKEN || '')
      ? process.env.LATCH_LISTENER_TOKEN : randomBytes(16).toString('hex')
    const acquired = this.db(db => transaction(db, () => {
      const previous = one(db, 'SELECT token,pid,started FROM listener')
      if (previous.token && previous.pid && !processAlive(previous.pid, previous.started))
        run(db, 'UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?', previous.token)
      return run(db, 'UPDATE listener SET token=?,until=?,error=NULL,pid=?,started=? WHERE until<=?',
        token, now() + 120, process.pid, processStart(process.pid), now()).changes
    }))
    if (!acquired) return
    let delay = interval
    try {
      while (!signal?.aborted) {
        this.transport.start?.()
        if (!this.db(db => run(db, 'UPDATE listener SET until=? WHERE token=?', now() + 120, token).changes)) return
        try {
          if (!await this.tick(token)) return
          this.db(db => run(db, 'UPDATE listener SET error=NULL WHERE token=?', token))
          delay = interval
        } catch {
          this.db(db => run(db, "UPDATE listener SET error='listener_error' WHERE token=?", token))
          delay = Math.min(300, delay * 2)
        }
        const until = Date.now() + delay * 1000
        while (!signal?.aborted && Date.now() < until) {
          await sleep(Math.min(1000, until - Date.now()))
          if (!this.db(db => this.owns(db, token) && one(db, 'SELECT desired,deadline FROM state').desired !== 0 &&
              one(db, 'SELECT deadline FROM state').deadline > now())) break
        }
      }
    } finally {
      this.transport.close?.()
      this.db(db => run(db, 'UPDATE listener SET token=NULL,until=0,pid=NULL,started=NULL WHERE token=?', token))
    }
  }
}
function lstatExists(path) {
  try { lstatSync(path); return true } catch (e) { if (e.code === 'ENOENT') return false; throw e }
}
