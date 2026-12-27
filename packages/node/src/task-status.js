import { decryptBytes, requireLocalKey } from './local-key.js'

/** Read a result persisted by the Python TaskStore using the same local keys. */
export async function readTaskStatus(path, taskId, identity, boxKey) {
  if (typeof taskId !== 'string' || taskId.length !== 36 ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(taskId)) {
    throw new Error('invalid task ID')
  }
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(path, { readOnly: true })
  try {
    const owner = db.prepare('SELECT peer FROM latch_task_owner WHERE singleton=1').get()
    if (!owner || owner.peer !== identity.peerId) throw new Error('task store owner mismatch')
    if (db.prepare("SELECT 1 FROM sqlite_master WHERE name='latch_task_local_key'").get() &&
        db.prepare('SELECT 1 FROM latch_task_local_key WHERE singleton=1').get()) requireLocalKey(db, boxKey, identity.peerId)
    const row = db.prepare('SELECT state,result,expires FROM latch_task_jobs WHERE id=?').get(taskId)
    if (!row) return null
    let result = null
    if (row.result) {
      result = JSON.parse(decryptBytes(row.result, boxKey, identity.peerId, taskId).toString('utf8'))
    }
    const state = row.state === 'pending' && row.expires <= Math.floor(Date.now() / 1000) ? 'expired' : row.state
    return { task_id: taskId, state, result }
  } finally { db.close() }
}
