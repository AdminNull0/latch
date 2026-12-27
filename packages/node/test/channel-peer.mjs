// Isolated Docker test helper. Never use the local HTTP transport for production.
import { Channel, NtfyTransport } from '../src/index.js'
const [root, action] = process.argv.slice(2)
const channel = new Channel(root, { transport: new NtfyTransport('http://127.0.0.1:8080', { allowLocalHttp: true }) })
if (action === 'run') { await channel.start(60); await channel.run({ interval: 1 }) }
else if (action === 'send') console.log(JSON.stringify({ id: await channel.sendContext('review', 'Node context') }))
else if (action === 'task') console.log(JSON.stringify({ id: await channel.submitTask('tool.echo', { text: 'echo' }, { authorized: true }) }))
else if (action === 'inbox') console.log(JSON.stringify(await channel.inbox()))
else if (action === 'stop') channel.stop()
else throw new Error('invalid test action')
