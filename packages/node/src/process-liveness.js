/** Best-effort check in the local PID namespace. */
import { readFileSync } from 'node:fs'

export function processAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid <= 0) return false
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
