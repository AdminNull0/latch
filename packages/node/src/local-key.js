import { createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes } from 'node:crypto'

export function resultKey(box, owner) {
  const jwk = box.export({ format: 'jwk' })
  if (jwk.crv !== 'X25519' || !jwk.d) throw new Error('invalid box key')
  return Buffer.from(hkdfSync('sha256', Buffer.from(jwk.d, 'base64url'),
    Buffer.from(owner, 'hex'), Buffer.from('latch-local-task-result-v1'), 32))
}
export function keyTag(box, owner) {
  return createHash('sha256').update(resultKey(box, owner)).digest('hex')
}
export function encryptBytes(bytes, box, owner, id) {
  const nonce = randomBytes(12), cipher = createCipheriv('aes-256-gcm', resultKey(box, owner), nonce)
  cipher.setAAD(Buffer.from(id, 'ascii'))
  return Buffer.concat([nonce, cipher.update(bytes), cipher.final(), cipher.getAuthTag()])
}
export function decryptBytes(value, box, owner, id) {
  const blob = Buffer.from(value)
  if (blob.length < 28) throw new Error('invalid stored result')
  const cipher = createDecipheriv('aes-256-gcm', resultKey(box, owner), blob.subarray(0, 12))
  cipher.setAAD(Buffer.from(id, 'ascii'))
  cipher.setAuthTag(blob.subarray(-16))
  return Buffer.concat([cipher.update(blob.subarray(12, -16)), cipher.final()])
}
export function requireLocalKey(db, box, owner) {
  const row = db.prepare('SELECT key_tag FROM latch_task_local_key WHERE singleton=1').get()
  if (!row || row.key_tag !== keyTag(box, owner)) throw new Error('local result key changed')
}
export function bindLocalKey(db, box, owner) {
  const row = db.prepare('SELECT key_tag FROM latch_task_local_key WHERE singleton=1').get()
  if (row) requireLocalKey(db, box, owner)
  else {
    for (const item of db.prepare('SELECT id,result FROM latch_task_jobs WHERE result IS NOT NULL').iterate())
      decryptBytes(item.result, box, owner, item.id)
    db.prepare('INSERT INTO latch_task_local_key VALUES (1,?)').run(keyTag(box, owner))
  }
  db.prepare('INSERT OR IGNORE INTO latch_task_key_history VALUES (?)').run(keyTag(box, owner))
}
