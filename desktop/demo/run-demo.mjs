/**
 * Build the frontend (unless NYX_DEMO_SKIP_BUILD=1), serve it with `vite
 * preview`, then run the Playwright demo against it.
 */
import { spawn } from 'node:child_process'
import http from 'node:http'
import net from 'node:net'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const desktopDir = path.resolve(here, '..')
const repoRoot = path.resolve(desktopDir, '..')
const frontendDir = path.join(repoRoot, 'frontend')
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm'
let port = Number(process.env.NYX_DEMO_PORT || 0)

// 4173 is a popular dev port and may already belong to an unrelated project.
// Pick a free one instead of letting `vite preview` race another server.
function findFreePort(start = 4317) {
  return new Promise((resolve, reject) => {
    const tryPort = (candidate) => {
      const server = net.createServer()
      server.unref()
      server.once('error', () => tryPort(candidate + 1))
      server.listen(candidate, '127.0.0.1', () => {
        const { port: free } = server.address()
        server.close(() => resolve(free))
      })
    }
    tryPort(start)
  })
}

function run(command, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: 'inherit',
      shell: process.platform === 'win32',
      ...options,
    })
    child.on('error', reject)
    child.on('exit', (code) => {
      if (code === 0) resolve()
      else reject(new Error(`${command} ${args.join(' ')} exited with ${code}`))
    })
  })
}

function waitForServer(url, attempts = 60) {
  return new Promise((resolve, reject) => {
    const attempt = (remaining) => {
      const req = http.get(url, (response) => {
        response.resume()
        if (response.statusCode && response.statusCode < 500) resolve()
        else retry(remaining)
      })
      req.on('error', () => retry(remaining))
      req.setTimeout(1000, () => {
        req.destroy()
        retry(remaining)
      })
    }
    const retry = (remaining) => {
      if (remaining <= 0) reject(new Error(`Preview did not start at ${url}`))
      else setTimeout(() => attempt(remaining - 1), 500)
    }
    attempt(attempts)
  })
}

function stopTree(child) {
  if (!child || child.killed) return
  if (process.platform === 'win32') {
    spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' })
  } else {
    try {
      process.kill(-child.pid, 'SIGTERM')
    } catch {
      try { child.kill('SIGTERM') } catch {}
    }
  }
}

async function main() {
  if (process.env.NYX_DEMO_SKIP_BUILD !== '1') {
    await run(npm, ['run', 'build'], { cwd: frontendDir })
  }

  if (!port) port = await findFreePort()
  const baseURL = `http://127.0.0.1:${port}`
  console.log(`[demo] preview at ${baseURL}`)

  const preview = spawn(
    npm,
    ['run', 'preview', '--', '--host', '127.0.0.1', '--port', String(port), '--strictPort'],
    {
      cwd: frontendDir,
      stdio: 'inherit',
      shell: process.platform === 'win32',
      detached: process.platform !== 'win32',
    },
  )

  try {
    await waitForServer(baseURL)
    await run(process.execPath, [path.join(here, 'workbench-demo.mjs')], {
      cwd: desktopDir,
      shell: false,
      env: { ...process.env, NYX_DEMO_URL: baseURL },
    })
  } finally {
    stopTree(preview)
  }
}

main().catch((error) => {
  console.error('[demo] failed:', error)
  process.exitCode = 1
})
