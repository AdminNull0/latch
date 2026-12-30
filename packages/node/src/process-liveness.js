/** Best-effort check in the local PID namespace. */
import { readFileSync } from 'node:fs'

let bootId
export function processStart(pid) {
  if (process.platform !== 'linux' || !Number.isSafeInteger(pid) || pid <= 0) return null
  try {
    bootId ??= readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim()
    const ticks = readFileSync('/proc/' + pid + '/stat', 'utf8').split(')').at(-1).trim().split(/\s+/)[19]
    return bootId && ticks ? 'linux:' + bootId + ':' + ticks : null
  } catch { return null }
}

export function processAlive(pid, started = null) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false
  const current = started && processStart(pid)
  if (current && current !== started) return false
  try {
    process.kill(pid, 0)
    if (process.platform === 'linux') {
      try { if (readFileSync('/proc/' + pid + '/stat', 'utf8').split(')').at(-1).trimStart().startsWith('Z ')) return false }
      catch { /* procfs may be unavailable */ }
    }
    return true
  }
  catch (error) { return error.code === 'EPERM' }
}
