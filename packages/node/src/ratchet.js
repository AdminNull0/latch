/** Node adapter for the shared Python/vodozemac ratchet implementation. */
import { execFile } from 'node:child_process'

const commands = new Set(['offer', 'start', 'send', 'publish', 'poll', 'publish-acks', 'status', 'pending', 'complete', 'outbox', 'prune'])

export function runRatchet(state, command, { argument, input = '', python = process.env.LATCH_PYTHON ||
  (process.platform === 'win32' ? 'python' : 'python3') } = {}) {
  if (!commands.has(command) || typeof state !== 'string' || !state ||
    typeof input !== 'string' || Buffer.byteLength(input) > 8192 ||
    (argument != null && typeof argument !== 'string')) throw new Error('invalid ratchet operation')
  const args = ['-m', 'latch.ratchet', '--state', state, command]
  if (argument != null) args.push(argument)
  return new Promise((resolve, reject) => {
    const child = execFile(python, args, { timeout: 90000, maxBuffer: 1024 * 1024, windowsHide: true },
      (error, stdout) => {
        if (error) return reject(new Error('Latch ratchet operation failed'))
        try { resolve(JSON.parse(stdout)) } catch { reject(new Error('Invalid ratchet response')) }
      })
    child.stdin.on('error', () => {})
    child.stdin.end(input)
  })
}
