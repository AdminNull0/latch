import { verifyMailEnvelope } from './secure-mail.js'

/** Transport only. All messages must be independently authenticated by Latch. */
export class NtfyTransport {
  constructor(origin = 'https://ntfy.sh', { allowLocalHttp = false } = {}) {
    const u = new URL(origin)
    if (!(u.protocol === 'https:' || (allowLocalHttp && u.protocol === 'http:' && u.hostname === '127.0.0.1')) ||
        u.username || u.password || u.pathname !== '/' || u.search || u.hash) throw new Error('invalid origin')
    this.origin = u.origin
  }
  url(topic) {
    if (typeof topic !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(topic) || /\s/.test(topic)) throw new Error('invalid topic')
    return this.origin + '/' + topic
  }
  async publish(topic, envelope, descriptor) {
    verifyMailEnvelope(envelope, descriptor)
    const body = JSON.stringify(envelope)
    if (Buffer.byteLength(body) > 4096) throw new Error('message too large')
    const res = await fetch(this.url(topic), { method: 'POST', body, redirect: 'error',
      headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-Firebase': 'no' }, signal: AbortSignal.timeout(10000) })
    if (!res.ok) {
      const error = new Error('ntfy publish failed')
      error.status = res.status
      throw error
    }
    const event = JSON.parse(await bounded(res, 8192))
    if (!event || event.event !== 'message' || event.topic !== topic || typeof event.id !== 'string' ||
        event.id.length < 1 || event.id.length > 128) throw new Error('invalid ntfy response')
    return event.id
  }
  async readEnvelopes(topic, recipient, trusted) {
    return (await this.readEvents(topic, recipient, trusted)).map(x => x.envelope)
  }
  async readEvents(topic, recipient, trusted) {
    const res = await fetch(this.url(topic) + '/json?poll=1&since=all', { redirect: 'error', signal: AbortSignal.timeout(10000) })
    if (!res.ok) {
      const error = new Error('ntfy poll failed')
      error.status = res.status
      if (res.status === 429) error.retryAfter = Math.min(300, Math.max(1, Number(res.headers.get('retry-after')) || 30))
      throw error
    }
    if (res.headers.get('x-messages-truncated') === '1') throw new Error('ntfy poll truncated')
    const lines = (await bounded(res, 1048576)).split('\n')
    const result = []
    for (const line of lines) {
      if (Buffer.byteLength(line) > 8192) continue
      try {
        const event = JSON.parse(line)
        if (event.event !== 'message' || event.topic !== topic || typeof event.message !== 'string' ||
            typeof event.id !== 'string' || event.id.length < 1 || event.id.length > 128) continue
        const envelope = JSON.parse(event.message)
        const descriptor = trusted instanceof Map ? trusted.get(envelope.sender) :
          Object.hasOwn(trusted, envelope.sender) ? trusted[envelope.sender] : null
        if (!descriptor || envelope.recipient !== recipient) continue
        verifyMailEnvelope(envelope, descriptor)
        result.push({ eventId: event.id, envelope })
      } catch { /* Untrusted events are ignored. */ }
    }
    return result
  }
}
async function bounded(response, limit) {
  const reader = response.body.getReader()
  const chunks = []
  let size = 0
  try {
    for (;;) {
      const { done, value } = await reader.read()
      if (done) break
      size += value.byteLength
      if (size > limit) throw new Error('oversized response')
      chunks.push(Buffer.from(value))
    }
  } finally { await reader.cancel().catch(() => {}) }
  return new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks))
}
