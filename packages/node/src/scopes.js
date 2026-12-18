/** Map task names to invite scopes (protocol v1). */

const TASK_SCOPES = {
  get_session_summary: 'session.read',
  'tool.echo': 'tool.echo',
}

export function requiredScopeForTask(task) {
  if (!task || typeof task !== 'string') return 'session.read'
  if (Object.prototype.hasOwnProperty.call(TASK_SCOPES, task)) return TASK_SCOPES[task]
  if (task.startsWith('tool.')) return task
  return 'session.read'
}
