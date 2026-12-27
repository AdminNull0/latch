#!/usr/bin/env node
import { parseCommand, parseCommandJson, expandMacro, commandTypes } from './commands.js'

const chunks = []
let size = 0
try {
  for await (const chunk of process.stdin) {
    size += chunk.length
    if (size > 32768) throw new Error('input too large')
    chunks.push(chunk)
  }
  const input = Buffer.concat(chunks).toString('utf8')
  const action = process.argv[2] ?? 'parse'
  let result
  if (action === 'parse') result = parseCommand(input.replace(/\r?\n$/, ''))
  else if (action === 'validate') result = commandTypes.validate(parseCommandJson(input))
  else if (action === 'expand') {
    const x = parseCommandJson(input)
    result = expandMacro(x.name, x.parameters, x.macros)
  } else throw new Error('unknown command')
  console.log(JSON.stringify(result))
} catch {
  console.error('Latch command failed. Check input and local configuration.')
  process.exitCode = 1
}
