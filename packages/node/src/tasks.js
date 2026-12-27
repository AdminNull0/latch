/** Data-only A2A tasks carried inside signed, encrypted Latch mail. */
import { randomUUID } from 'node:crypto'
import { sealMail, openMail, createMailDescriptor, verifyMailEnvelope } from './secure-mail.js'

const uuid4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
const actionPattern = /^[a-z][a-z0-9_.-]{0,63}$/
const valid = condition => { if (!condition) throw new Error('invalid task data') }
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x)
const shape = (x, keys) => object(x) && Object.keys(x).length === keys.length && keys.every(k => Object.hasOwn(x, k))
function check(value, depth = 0) {
  valid(depth <= 12)
  if (value === null || typeof value === 'boolean' || typeof value === 'string' ||
      Number.isSafeInteger(value)) return
  if (Array.isArray(value)) { value.forEach(x => check(x, depth + 1)); return }
  if (object(value) && [Object.prototype, null].includes(Object.getPrototypeOf(value))) {
    Object.values(value).forEach(x => check(x, depth + 1)); return
  }
  valid(false)
}
function encode(value) {
  check(value)
  const text = JSON.stringify(value).replace(/[\u007f-\uffff]/g,
    c => '\\u' + c.charCodeAt(0).toString(16).padStart(4, '0'))
  valid(text.length <= 4096)
  return text
}
function request(x) {
  valid(shape(x, ['type', 'task_id', 'action', 'arguments']) && x.type === 'latch.task.v1' &&
    typeof x.task_id === 'string' && x.task_id.length === 36 && uuid4.test(x.task_id) && typeof x.action === 'string' &&
    actionPattern.test(x.action) && !/\s/.test(x.action) && object(x.arguments))
  encode(x)
  return x
}
export async function prepareTask(identity, recipientDescriptor, peerId, action, args) {
  const id = randomUUID()
  const task = request({ type: 'latch.task.v1', task_id: id, action, arguments: args })
  return sealMail(identity, recipientDescriptor, peerId, encode(task), { id })
}
export async function readTask(envelope, senderDescriptor, identity, boxKey) {
  const task = request(JSON.parse(await openMail(envelope, senderDescriptor, identity, boxKey)))
  valid(task.task_id === envelope.id)
  return task
}
export async function prepareResult(identity, requesterDescriptor, taskId, status, result) {
  valid(typeof taskId === 'string' && taskId.length === 36 && uuid4.test(taskId) && ['completed', 'failed'].includes(status))
  return sealMail(identity, requesterDescriptor, requesterDescriptor.peer_id,
    encode({ type: 'latch.task.result.v1', task_id: taskId, status, result }))
}
export async function readResult(envelope, responderDescriptor, identity, boxKey, originalTask) {
  verifyMailEnvelope(originalTask, createMailDescriptor(identity, boxKey))
  valid(originalTask.sender === identity.peerId && originalTask.recipient === responderDescriptor.peer_id)
  const value = JSON.parse(await openMail(envelope, responderDescriptor, identity, boxKey))
  valid(shape(value, ['type', 'task_id', 'status', 'result']) && value.type === 'latch.task.result.v1' &&
    value.task_id === originalTask.id && ['completed', 'failed'].includes(value.status))
  encode(value)
  return value
}

/** Verify a result before signing its delivery receipt. Persist both before publishing. */
export async function prepareResultReceipt(envelope, responderDescriptor, identity, boxKey, originalTask) {
  await readResult(envelope, responderDescriptor, identity, boxKey, originalTask)
  return sealMail(identity, responderDescriptor, responderDescriptor.peer_id,
    encode({ type: 'latch.task.receipt.v1', task_id: originalTask.id, result_id: envelope.id }))
}
