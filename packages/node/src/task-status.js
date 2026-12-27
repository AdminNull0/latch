import { createDecipheriv, hkdfSync } from 'node:crypto'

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
    const row = db.prepare('SELECT state,result,expires FROM latch_task_jobs WHERE id=?').get(taskId)
    if (!row) return null
    let result = null
    if (row.result) {
      const jwk = boxKey.export({ format: 'jwk' })
      if (jwk.crv !== 'X25519' || !jwk.d) throw new Error('invalid box key')
      const key = Buffer.from(hkdfSync('sha256', Buffer.from(jwk.d, 'base64url'),
        Buffer.from(identity.peerId, 'hex'), Buffer.from('latch-local-task-result-v1'), 32))
      const blob = Buffer.from(row.result)
      if (blob.length < 28) throw new Error('invalid stored result')
      const cipher = createDecipheriv('aes-256-gcm', key, blob.subarray(0, 12))
      cipher.setAAD(Buffer.from(taskId, 'ascii'))
      cipher.setAuthTag(blob.subarray(-16))
      result = JSON.parse(Buffer.concat([cipher.update(blob.subarray(12, -16)), cipher.final()]).toString('utf8'))
    }
    const state = row.state === 'pending' && row.expires <= Math.floor(Date.now() / 1000) ? 'expired' : row.state
    return { task_id: taskId, state, result }
  } finally { db.close() }
}
