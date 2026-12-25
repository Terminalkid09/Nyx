/**
 * Shared harness for the real Electron E2E suite and the recorded tour.
 *
 * It starts the deliberately vulnerable local target and the real Electron app
 * (which spawns the real FastAPI backend), waits for readiness, and exposes a
 * tiny token-aware API client. Nothing here mocks the product's API.
 */
import { _electron as electron } from 'playwright'
import { spawn } from 'node:child_process'
import fsSync from 'node:fs'
import fs from 'node:fs/promises'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

export const DEFAULT_SESSION_ID = '00000000-0000-0000-0000-000000000001'

export const here = path.dirname(fileURLToPath(import.meta.url))
export const desktopDir = path.resolve(here, '..')
export const repoRoot = path.resolve(desktopDir, '..')

export function pythonExec() {
  if (process.env.NYX_PYTHON) return process.env.NYX_PYTHON
  const candidates = process.platform === 'win32'
    ? [path.join(repoRoot, '.venv315', 'Scripts', 'python.exe'), 'python']
    : [path.join(repoRoot, '.venv315', 'bin', 'python'), 'python3', 'python']
  for (const candidate of candidates) {
    if (!candidate.includes(path.sep)) return candidate
    if (fsSync.existsSync(candidate)) return candidate
  }
  return candidates[0]
}

export function pythonPath() {
  const exec = pythonExec()
  const dir = path.dirname(exec)
  if (exec.includes(path.sep)) {
    return `${dir}${path.delimiter}${process.env.PATH || ''}`
  }
  return process.env.PATH || ''
}

export function freePort(start = 8400) {
  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.unref()
    server.once('error', () => resolve(freePort(start + 1)))
    server.listen(start, '127.0.0.1', () => server.close(() => resolve(start)))
    setTimeout(() => reject(new Error('No free port found')), 5000)
  })
}

export async function waitFor(check, timeout = 30_000, interval = 150, label = 'condition') {
  const deadline = Date.now() + timeout
  let lastError
  while (Date.now() < deadline) {
    try {
      const value = await check()
      if (value) return value
    } catch (error) {
      lastError = error
    }
    await new Promise((resolve) => setTimeout(resolve, interval))
  }
  throw new Error(`Timed out waiting for ${label}${lastError ? `: ${lastError.message}` : ''}`)
}

async function waitForHttp(url, timeout = 20_000) {
  return waitFor(async () => {
    const response = await fetch(url)
    return response.ok
  }, timeout, 200, `HTTP ${url}`)
}

export async function startTarget(port) {
  const child = spawn(pythonExec(), [path.join(desktopDir, 'demo', 'target_server.py'), '--port', String(port), '--quiet'], {
    cwd: repoRoot,
    env: { ...process.env, PYTHONUNBUFFERED: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
  let stderr = ''
  child.stderr.on('data', (chunk) => { stderr += chunk.toString() })
  const target = `http://127.0.0.1:${port}`
  await waitForHttp(`${target}/health`)
  return {
    child,
    target,
    stop: async () => {
      child.kill('SIGTERM')
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 2000)
        child.once('exit', () => { clearTimeout(timer); resolve() })
      })
    },
    stderr: () => stderr,
  }
}

export async function startOpenWrtEmulator() {
  const child = spawn(pythonExec(), [path.join(here, 'openwrt_emulator.py')], {
    cwd: repoRoot,
    env: { ...process.env, PYTHONUNBUFFERED: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
    windowsHide: true,
  })
  let stdout = ''
  let stderr = ''
  let exitError = null
  child.stdout.on('data', (chunk) => { stdout += chunk.toString() })
  child.stderr.on('data', (chunk) => { stderr += chunk.toString() })
  child.once('exit', (code, signal) => {
    exitError = new Error(`OpenWrt emulator exited early (code=${code}, signal=${signal}): ${stderr.slice(-600)}`)
  })
  const info = await waitFor(() => {
    if (exitError) throw exitError
    const newline = stdout.indexOf('\n')
    if (newline === -1) return null
    const line = stdout.slice(0, newline).trim()
    try {
      const parsed = JSON.parse(line)
      return parsed?.port ? parsed : null
    } catch {
      return null
    }
  }, 30_000, 150, 'OpenWrt emulator startup')
  return {
    ...info,
    child,
    stop: async () => {
      child.kill('SIGTERM')
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, 2000)
        child.once('exit', () => { clearTimeout(timer); resolve() })
      })
    },
    stderr: () => stderr,
  }
}

export async function launchApp({ recordVideo = false, videoDir, width = 1440, height = 900 } = {}) {
  const apiPort = await freePort(8400)
  const proxyPort = await freePort(apiPort + 1)
  const userData = await fs.mkdtemp(path.join(os.tmpdir(), 'nyx-e2e-'))
  const env = {
    ...process.env,
    PATH: pythonPath(),
    NYX_API_PORT: String(apiPort),
    NYX_PROXY_PORT: String(proxyPort),
    API_REQUIRE_SESSION_TOKEN: '1',
    NYX_E2E: '1',
    // Keep each E2E/demo launch on its own Electron userData. Without this,
    // consecutive runs share the installed app's data directory and the
    // single-instance lock: the second run can quit before opening a window.
    NYX_E2E_USER_DATA: userData,
    INTERCEPTOR_PAUSE_TTL_SECONDS: '60',
  }
  const app = await electron.launch({
    args: ['.', `--user-data-dir=${userData}`],
    cwd: desktopDir,
    env,
    timeout: 120_000,
    recordVideo: recordVideo ? { dir: videoDir || path.join(userData, 'video'), size: { width, height } } : undefined,
  })
  if (process.env.NYX_E2E_DEBUG) {
    // Playwright keeps the Electron process stdout/stderr; mirror it so a CI
    // launch failure shows the backend reason instead of only the timeout.
    app.process().stdout?.on('data', (chunk) => process.stdout.write(`[electron] ${chunk}`))
    app.process().stderr?.on('data', (chunk) => process.stderr.write(`[electron] ${chunk}`))
  }
  let page = null
  try {
    await waitFor(() => {
      for (const candidate of app.windows()) {
        if (candidate.url().startsWith('http://127.0.0.1:')) {
          page = candidate
          return true
        }
      }
      return false
    }, 120_000, 400, 'Nyx main window')
    await page.getByText('Dashboard', { exact: true }).first().waitFor({ timeout: 120_000 })
    const skip = page.getByText('Skip Tour')
    if (await skip.isVisible().catch(() => false)) await skip.click()
  } catch (error) {
    // Do not leave a half-started Electron process behind: it keeps the
    // single-instance lock and makes the next run fail too. Print why the
    // window never appeared before closing the profile.
    const backendLog = await fs
      .readFile(path.join(userData, 'runtime', 'nyx-backend.log'), 'utf8')
      .catch(() => '')
    let processInfo = null
    try {
      const electronProcess = app.process()
      processInfo = electronProcess ? { exitCode: electronProcess.exitCode, pid: electronProcess.pid } : null
    } catch {}
    console.error('[e2e] launch diagnostics:', {
      windows: app.windows().map((candidate) => candidate.url()),
      process: processInfo,
      tokenPresent: fsSync.existsSync(path.join(userData, 'data', 'session.token')),
      backendLog: backendLog.slice(-4000),
    })
    await app.close().catch(() => {})
    throw error
  }
  const base = new URL(page.url()).origin
  let token = (await fs.readFile(path.join(userData, 'data', 'session.token'), 'utf8')).trim()
  const version = await app.evaluate(({ app: electronApp }) => electronApp.getVersion())

  // Desktop may move the proxy to the next free port when the requested one
  // is taken. Trust the backend's reported port instead of the requested value.
  const proxySettings = await fetch(`${base}/api/settings/proxy`, {
    headers: { 'X-Nyx-Token': token },
  }).then((response) => response.ok ? response.json() : null).catch(() => null)
  const effectiveProxyPort = Number(proxySettings?.port) || proxyPort

  const api = async (method, route, body, { timeout = 60_000 } = {}) => {
    // The desktop backend can restart between launch and the first API call
    // (for example after a slow first scan) and writes a fresh session token.
    // A single re-read keeps long benchmarks from failing on a stale token.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      const response = await fetch(`${base}${route}`, {
        method,
        headers: {
          'X-Nyx-Token': token,
          ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        },
        body: body === undefined ? undefined : JSON.stringify(body),
        signal: AbortSignal.timeout(timeout),
      })
      const text = await response.text()
      let data = null
      try { data = text ? JSON.parse(text) : null } catch { data = text }
      if (response.ok) return data
      if ((response.status === 401 || response.status === 403) && attempt === 0) {
        token = (await fs.readFile(path.join(userData, 'data', 'session.token'), 'utf8')).trim()
        continue
      }
      throw new Error(`${method} ${route} -> ${response.status}: ${typeof data === 'string' ? data.slice(0, 400) : JSON.stringify(data)}`)
    }
    throw new Error(`${method} ${route} -> unauthorized after token refresh`)
  }

  const close = async (videoOutput) => {
    let video = null
    try { video = page.video() } catch {}
    await app.close()
    // The recording lives inside userData; save it before deleting the profile.
    if (video && videoOutput) {
      await fs.mkdir(path.dirname(videoOutput), { recursive: true })
      await video.saveAs(videoOutput).catch((error) => {
        console.warn('[e2e] video save failed:', error.message)
      })
    }
    await fs.rm(userData, { recursive: true, force: true }).catch(() => {})
    return video
  }

  return {
    app, page, base, token, version, apiPort, proxyPort: effectiveProxyPort,
    userData, backendLog: path.join(userData, 'runtime', 'nyx-backend.log'),
    api, close,
  }
}

export async function configureEngagement(api, target) {
  await api('POST', '/api/scope/', {
    session_id: DEFAULT_SESSION_ID,
    name: 'E2E local target',
    rule_type: 'include',
    pattern: new URL(target).hostname,
    is_regex: false,
    match_domain: false,
    protocols: [],
    order: 0,
  })
  const roe = await api('POST', '/api/roe', {
    name: 'E2E signed engagement',
    targets: [new URL(target).hostname],
    // policy_allows() matches the whole URL with fnmatch, so a bare
    // host/path string would never exclude anything.
    exclusions: ['*/blocked*'],
    max_rps: 50,
  })
  return roe
}

export async function gotoRoute(app, route) {
  const { page, base } = app
  const target = new URL(route, base)
  // Every route is an in-app navigation. Workbench reads `?tool=` from
  // useSearchParams, so a query change does not need a full page reload; a
  // reload made the tour flash through a blank frame between segments.
  await page.evaluate(({ pathname, search }) => {
    window.history.pushState({}, '', `${pathname}${search}`)
    window.dispatchEvent(new PopStateEvent('popstate'))
  }, { pathname: target.pathname, search: target.search })
  await page.waitForFunction(
    ({ pathname, search }) => window.location.pathname === pathname && window.location.search === search,
    { pathname: target.pathname, search: target.search },
    { timeout: 10_000 },
  )
  // Give React one paint to apply the new route before the caller waits for
  // page-specific content.
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))))
  await page.locator('body').waitFor({ timeout: 30_000 })
  return page
}

export async function screenshot(page, file) {
  await fs.mkdir(path.dirname(file), { recursive: true })
  await page.screenshot({ path: file, fullPage: false })
  return file
}
