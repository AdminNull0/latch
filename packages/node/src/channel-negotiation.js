/** Wire validation for authenticated channel advertisements. */
export const COMMANDS = 'latch.commands.v2'
export const TASKS = 'latch.tasks.v1'
export const TEXT = 'latch.text.v1'
const object = x => x !== null && typeof x === 'object' && !Array.isArray(x)
const keys = (x, expected) => object(x) && Object.keys(x).length === expected.length &&
  expected.every(k => Object.hasOwn(x, k))
const matches = (pattern, value) => typeof value === 'string' && pattern.exec(value)?.[0] === value
export function validateAdvertisement(body) {
  if (!(keys(body, ['features', 'types', 'revision']) &&
    Number.isSafeInteger(body.revision) && body.revision >= 1 &&
    Array.isArray(body.features) && body.features.length >= 1 && body.features.length <= 3 &&
    new Set(body.features).size === body.features.length && body.features.includes(COMMANDS) &&
    body.features.every(f => [COMMANDS, TASKS, TEXT].includes(f)) &&
    object(body.types) && Object.keys(body.types).length <= 16 &&
    Object.entries(body.types).every(([n, h]) => matches(/^[a-z][a-z0-9_.-]{0,63}$/, n) &&
      matches(/^[0-9a-f]{64}$/, h)))) throw new Error('invalid capability advertisement')
  return body
}
