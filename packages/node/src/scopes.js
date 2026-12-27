/** Map task names to invite scopes (protocol v1). */

const TASK_SCOPES = {
  get_session_summary: 'session.read',
  'tool.echo': 'tool.echo',
}

export function requiredScopeForTask(task, registry = TASK_SCOPES) {
  if (typeof task !== 'string' || !Object.hasOwn(registry, task)) return null
  return registry[task]
}

export function taskRegistry(custom = {}) {
  const registry = Object.assign(Object.create(null), TASK_SCOPES)
  for (const [task, scope] of Object.entries(custom)) {
    if (!task || typeof scope !== 'string' || !scope) throw new Error('invalid_task_registry')
    registry[task] = scope
  }
  return registry
}
