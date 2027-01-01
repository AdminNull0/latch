/** Opt-in Python/Iroh bridge. Envelopes stay signed and encrypted across routes. */
import { execFile, spawn } from 'node:child_process'
import { join, resolve } from 'node:path'
import { lstatSync, readFileSync } from 'node:fs'
import { NtfyTransport } from './ntfy.js'
import { verifyMailEnvelope } from './secure-mail.js'

export class AdaptiveTransport {
  constructor(directory, { python = process.env.LATCH_PYTHON || (process.platform === 'win32' ? 'python' : 'python3') } = {}) {
    this.root = resolve(directory)
    this.python = python
    this.topic = JSON.parse(readFileSync(join(this.root, 'channel.json'), 'utf8')).topic
    const config = JSON.parse(readFileSync(join(this.root, 'routes.json'), 'utf8'))
    this.routes = config.routes
    if (Object.keys(config).sort().join(',') !== 'routes,v' || config.v !== 1 ||
      !Array.isArray(this.routes) || !this.routes.length || new Set(this.routes).size !== this.routes.length ||
      this.routes.some(r => !['iroh', 'ntfy'].includes(r))) throw new Error('invalid transport routes')
    const privacyPath = join(this.root, 'privacy.json')
    let privacyPresent = true
    try { lstatSync(privacyPath) } catch (error) {
      if (error.code !== 'ENOENT') throw error
      privacyPresent = false
    }
    if (privacyPresent) {
      const policy = JSON.parse(readFileSync(privacyPath, 'utf8'))
      if (!policy || Object.keys(policy).sort().join(',') !== 'allowed_routes,v' || policy.v !== 1 ||
        !Array.isArray(policy.allowed_routes) || !policy.allowed_routes.length ||
        new Set(policy.allowed_routes).size !== policy.allowed_routes.length ||
        policy.allowed_routes.some(r => !['iroh', 'ntfy'].includes(r)) ||
        this.routes.some(r => !policy.allowed_routes.includes(r))) throw new Error('transport privacy policy rejected')
    }
    this.ntfy = new NtfyTransport()
    this.worker = null
  }
  url(topic) {
    if (topic !== this.topic) throw new Error('wrong channel topic')
    return this.ntfy.url(topic)
  }
  start() {
    if (!this.routes?.includes('iroh') || (this.worker && this.worker.exitCode === null)) return
    const child = spawn(this.python, ['-m', 'latch.adaptive_cli', 'listen', this.root],
      { stdio: ['pipe', 'ignore', 'ignore'], windowsHide: true })
    child.on('error', () => { if (this.worker === child) this.worker = null })
    child.stdin.on('error', () => {})
    this.worker = child
  }
  close() {
    const child = this.worker
    this.worker = null
    if (!child) return
    child.stdin.end()
    const timer = setTimeout(() => { if (child.exitCode === null) child.kill() }, 5000)
    timer.unref()
    child.once('exit', () => clearTimeout(timer))
  }
  call(operation, input = '') {
    return new Promise((resolveResult, reject) => {
      const child = execFile(this.python, ['-m', 'latch.adaptive_cli', operation, this.root],
        { timeout: 80000, maxBuffer: 24 * 1024 * 1024, windowsHide: true }, (error, stdout) => {
          if (error) return reject(new Error('adaptive transport unavailable'))
          try { resolveResult(JSON.parse(stdout)) } catch { reject(new Error('invalid bridge response')) }
        })
      child.stdin.on('error', () => {})
      child.stdin.end(input)
    })
  }
  async publish(topic, envelope, descriptor) {
    this.url(topic)
    verifyMailEnvelope(envelope, descriptor)
    return this.call('publish', JSON.stringify(envelope))
  }
  async readEvents(topic, recipient, trusted) {
    this.url(topic)
    const rows = await this.call('read')
    const result = []
    for (const [eventId, envelope] of rows) {
      const descriptor = trusted instanceof Map ? trusted.get(envelope.sender) : trusted[envelope.sender]
      if (!descriptor || envelope.recipient !== recipient) continue
      verifyMailEnvelope(envelope, descriptor)
      result.push({ eventId, envelope })
    }
    return result
  }
  async readEnvelopes(topic, recipient, trusted) {
    return (await this.readEvents(topic, recipient, trusted)).map(row => row.envelope)
  }
}
