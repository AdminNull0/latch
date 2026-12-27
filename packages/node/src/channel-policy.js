import { existsSync, readFileSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { TypeRegistry, parseCommandJson } from './commands.js'
import { COMMANDS, TASKS, TEXT } from './channel-negotiation.js'
export { COMMANDS, TASKS, TEXT, validateAdvertisement } from './channel-negotiation.js'

const actions = new Set(['tool.echo', 'review.python', 'task.cancel'])
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x)
const keys = (x, expected) => object(x) && Object.keys(x).length === expected.length &&
  expected.every(k => Object.hasOwn(x, k))
const requireValid = ok => { if (!ok) throw new Error('invalid channel policy') }

export function loadChannelPolicy(root) {
  const path = join(root, 'commands.json')
  let policy = { v: 1, types: ['latch.message.v1', 'latch.context.v1'], actions: [], extensions: {}, macros: {} }
  if (existsSync(path)) {
    requireValid(statSync(path).size <= 32768)
    policy = parseCommandJson(readFileSync(path, 'utf8'))
  }
  return { policy, registry: validateChannelPolicy(policy) }
}

export function validateChannelPolicy(policy) {
  requireValid(keys(policy, ['v', 'types', 'actions', 'extensions', 'macros']) && policy.v === 1 &&
    Array.isArray(policy.types) && policy.types.length <= 16 &&
    Array.isArray(policy.actions) && policy.actions.length <= 32 && policy.actions.every(a => actions.has(a)) &&
    object(policy.extensions) && Object.keys(policy.extensions).length <= 32 &&
    object(policy.macros) && Object.keys(policy.macros).length <= 32)
  const registry = new TypeRegistry()
  for (const [type, spec] of Object.entries(policy.extensions)) {
    requireValid(keys(spec, ['required', 'optional']))
    registry.register(type, spec.required, spec.optional)
  }
  requireValid(policy.types.every(t => registry.schemas.has(t)))
  return registry
}

export function advertisement(registry, policy, legacy, tasks = true) {
  return { features: [COMMANDS, ...(tasks ? [TASKS] : []), ...(legacy ? [TEXT] : [])],
    types: registry.fingerprints(policy.types) }
}
