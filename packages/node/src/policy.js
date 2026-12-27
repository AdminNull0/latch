import { readFile } from 'node:fs/promises'
import { PeerClient } from './peer.js'

export function createPolicyClient({ identity, inviteFile, expectedPeerId, timeout = 2000 }) {
  if (!/^[0-9a-f]{64}$/.test(expectedPeerId)) throw new Error('invalid_policy_peer')
  const client = new PeerClient(identity, {
    expectedPeerId, taskScopes: { 'policy.decide': 'policy.decide' },
  })
  return async context => {
    try {
      const token = (await readFile(inviteFile, 'utf8')).trim()
      const result = await client.ask(token, { task: 'policy.decide', args: context, timeout })
      return result.type === 'task.result' && result.payload?.allowed === true
    } catch { return false }
  }
}
