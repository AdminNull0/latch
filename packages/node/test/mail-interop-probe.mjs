// Ephemeral test identities only. Input and output contain public envelopes.
import { createPrivateKey } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { Identity } from '../src/identity.js'
import { createMailDescriptor, openMail, sealMail } from '../src/secure-mail.js'

const request = JSON.parse(readFileSync(0, 'utf8'))
const identity = Identity.load(join(request.root, 'identity.json'))
const raw = Buffer.from(JSON.parse(readFileSync(join(request.root, 'box.json'), 'utf8')).private_key, 'hex')
const box = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b656e04220420', 'hex'), raw]),
  format: 'der', type: 'pkcs8' })
const descriptor = createMailDescriptor(identity, box)
const plaintext = await openMail(request.envelope, request.sender, identity, box)
let rejected = false
try { await openMail({ ...request.envelope, signature: '00'.repeat(64) }, request.sender, identity, box) }
catch { rejected = true }
const reply = await sealMail(identity, request.sender, request.sender.peer_id, plaintext + ' / node')
console.log(JSON.stringify({ descriptor, plaintext, rejected, reply }))
