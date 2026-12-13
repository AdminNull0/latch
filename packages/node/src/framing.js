/** Length-prefixed JSON framing (mirror of Python). */
const MAX_FRAME = 16 * 1024 * 1024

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

export async function readFrame(socket) {
  const header = await readExact(socket, 4)
  const len = header.readUInt32BE(0)
  if (len > MAX_FRAME) throw new Error('message_too_large')
  const body = await readExact(socket, len)
  return JSON.parse(body.toString('utf8'))
}
