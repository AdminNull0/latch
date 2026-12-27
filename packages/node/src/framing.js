/** Length-prefixed JSON framing (mirror of Python). */
const MAX_FRAME = 1024 * 1024

export function encodeFrame(obj) {
  // Compact JSON — must match Python separators=(",", ":")
  const body = Buffer.from(JSON.stringify(obj), 'utf8')
  if (body.length > MAX_FRAME) throw new Error('message_too_large')
  const header = Buffer.alloc(4)
  header.writeUInt32BE(body.length, 0)
  return Buffer.concat([header, body])
}

export function writeFrame(socket, obj) {
  socket.write(encodeFrame(obj))
}

function readExact(socket, n) {
  return new Promise((resolve, reject) => {
    const chunks = []
    let got = 0

    const finish = (err, buf) => {
      socket.off('readable', onReadable)
      socket.off('end', onEnd)
      socket.off('error', onError)
      socket.off('close', onEnd)
      if (err) reject(err)
      else resolve(buf)
    }

    const onReadable = () => {
      while (got < n) {
        const chunk = socket.read(n - got)
        if (chunk === null) return
        chunks.push(chunk)
        got += chunk.length
      }
      finish(null, Buffer.concat(chunks, n))
    }

    const onEnd = () => finish(new Error('connection closed while reading frame'))
    const onError = (err) => finish(err)

    socket.on('readable', onReadable)
    socket.on('end', onEnd)
    socket.on('close', onEnd)
    socket.on('error', onError)
    onReadable()
  })
}

export async function readFrame(socket, maxSize = MAX_FRAME) {
  const timer = setTimeout(() => socket.destroy(new Error('frame_timeout')), 30000)
  timer.unref()
  try {
    const header = await readExact(socket, 4)
    const len = header.readUInt32BE(0)
    if (len > maxSize) throw new Error('message_too_large')
    const body = await readExact(socket, len)
    const obj = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body))
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('malformed_frame')
    const pending = [[obj, 0]]
    let count = 0
    while (pending.length) {
      const [value, depth] = pending.pop()
      if (++count > 10000 || depth > 32) throw new Error('frame_complexity')
      if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('malformed_frame')
      if (value && typeof value === 'object') {
        for (const child of Object.values(value)) pending.push([child, depth + 1])
      }
    }
    return obj
  } finally {
    clearTimeout(timer)
  }
}
