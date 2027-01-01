#!/usr/bin/env node
import { spawn } from 'node:child_process'

const python = process.env.LATCH_PYTHON || (process.platform === 'win32' ? 'python' : 'python3')
const child = spawn(python, ['-m', 'latch.ratchet', ...process.argv.slice(2)], {
  stdio: 'inherit', windowsHide: true,
})
child.on('error', () => { console.error('Python ratchet runtime unavailable'); process.exitCode = 1 })
child.on('exit', code => { process.exitCode = code ?? 1 })
