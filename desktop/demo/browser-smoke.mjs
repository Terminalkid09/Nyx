/**
 * Real browser smoke/demo on the source Electron shell.
 *
 * Unlike `npm run demo` (deterministic screenshots with a mocked API), this
 * script starts a local HTTP target, launches the real main process and the
 * real backend in token mode, browses the target from the docked <webview>,
 * checks that the request reached the unified history, then switches
 * History → Browser and verifies the page is still alive.
 *
 * Run: cd desktop && npm run demo:browser
 */
import { _electron as electron } from 'playwright'
import fs from 'node:fs/promises'
import http from 'node:http'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const desktopDir = path.resolve(here, '..')
const repoRoot = path.resolve(desktopDir, '..')
const venvScripts = path.join(repoRoot, '.venv315', 'Scripts')
const output = process.env.NYX_BROWSER_SCREENSHOT || path.join(here, 'screenshots', 'browser-local-target.png')
const videoOutput = process.env.NYX_BROWSER_VIDEO || path.join(here, 'screenshots', 'browser-demo.webm')

function freePort(start = 8247) {
  return new Promise((resolve, reject) => {
    const server = net.createServer()
    server.unref()
    server.once('error', () => resolve(freePort(start + 1)))
    server.listen(start, '127.0.0.1', () => server.close(() => resolve(start)))
    server.once('listening', () => {})
    setTimeout(() => reject(new Error('No free port found')), 5000)
  })
}

async function waitFor(check, timeout = 20_000, interval = 250) {
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    try {
      if (await check()) return
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, interval))
  }
  throw new Error('Timed out waiting for the browser flow')
}

async function main() {
  const targetServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
    res.end('<!doctype html><html><head><title>Nyx local target</title></head><body><h1>Local target captured by Nyx</h1></body></html>')
  })
  await new Promise((resolve) => targetServer.listen(0, '127.0.0.1', resolve))
  const targetPort = targetServer.address().port
  const targetUrl = `http://127.0.0.1:${targetPort}/`

  const apiPort = await freePort(8247)
  const proxyPort = await freePort(apiPort + 1)
  const userData = await fs.mkdtemp(path.join(os.tmpdir(), 'nyx-browser-demo-'))
  const env = {
    ...process.env,
    PATH: `${venvScripts}${path.delimiter}${process.env.PATH || ''}`,
    NYX_API_PORT: String(apiPort),
    NYX_PROXY_PORT: String(proxyPort),
    // Exercise the same token gate the packaged app uses. This is the
    // regression that made the browser silently open in direct mode.
    API_REQUIRE_SESSION_TOKEN: '1',
  }

  await fs.mkdir(path.dirname(videoOutput), { recursive: true })
  const app = await electron.launch({
    args: ['.', `--user-data-dir=${userData}`],
    cwd: desktopDir,
    env,
    timeout: 120_000,
    // A real recording of the real run, not a mock: Playwright captures the
    // Electron page while the smoke drives the docked browser and the proxy.
    recordVideo: process.env.NYX_NO_VIDEO === '1' ? undefined : {
      dir: path.join(userData, 'video'),
      size: { width: 1280, height: 720 },
    },
  })
  let pageVideo = null
  try {
    let page = null
    await waitFor(() => {
      for (const candidate of app.windows()) {
        if (candidate.url().startsWith(`http://127.0.0.1:${apiPort}`)) {
          page = candidate
          return true
        }
      }
      return false
    }, 120_000, 500)
    if (!page) throw new Error('Nyx main window did not load')
    pageVideo = page.video()

    await page.getByText('Dashboard', { exact: true }).first().waitFor({ timeout: 120_000 })
    const skip = page.getByText('Skip Tour')
    if (await skip.isVisible().catch(() => false)) await skip.click()

    await page.getByText('Workbench', { exact: true }).first().click()
    await page.getByText('Traffic history').waitFor({ timeout: 30_000 })
    await page.getByRole('button', { name: 'Browser', exact: true }).click()

    const address = page.getByLabel('Browser address')
    await address.fill(targetUrl)
    await address.press('Enter')
    await page.waitForFunction(
      async (url) => {
        const view = document.querySelector('webview')
        try {
          if (!view || view.getURL?.() !== url || view.isLoading?.()) return false
          // getURL() changes at navigation start; wait for the guest document
          // itself so the screenshot cannot capture a blank first paint.
          return (await view.executeJavaScript?.('document.readyState')) === 'complete'
        } catch {
          return false
        }
      },
      targetUrl,
      { timeout: 30_000 },
    )

    const token = (await fs.readFile(path.join(userData, 'data', 'session.token'), 'utf8')).trim()
    const history = async () => {
      const response = await fetch(`http://127.0.0.1:${apiPort}/api/workbench/history?per_page=20`, {
        headers: { 'X-Nyx-Token': token },
      })
      if (!response.ok) throw new Error(`history returned ${response.status}`)
      return response.json()
    }

    let captured = null
    await waitFor(async () => {
      const body = await history()
      captured = (body.items || []).find((item) => item.url === targetUrl) || null
      return captured?.response_status === 200
    }, 20_000)

    if (captured.source !== 'browser') {
      throw new Error(`Browser traffic was tagged source=${captured.source}, expected source=browser`)
    }
    await page.screenshot({ path: output })

    await page.getByRole('button', { name: 'History', exact: true }).click()
    await page.getByText('Traffic history').waitFor({ timeout: 10_000 })
    await page.getByRole('button', { name: 'Browser', exact: true }).click()
    const survived = await page.waitForFunction(
      (url) => {
        const view = document.querySelector('webview')
        try { return view?.getURL?.() === url } catch { return false }
      },
      targetUrl,
      { timeout: 10_000 },
    ).then(() => true).catch(() => false)
    if (!survived) throw new Error('Browser webview reset after switching Workbench tools')

    console.log(`[browser-demo] ${JSON.stringify({
      target: targetUrl,
      captured: {
        method: captured.method,
        status: captured.response_status,
        source: captured.source,
      },
      survivedToolSwitch: true,
      screenshot: output,
      video: pageVideo ? videoOutput : null,
    })}`)
  } finally {
    await app.close()
    if (pageVideo) {
      try {
        await pageVideo.saveAs(videoOutput)
      } catch (error) {
        console.warn('[browser-demo] video save failed:', error.message)
      }
    }
    await new Promise((resolve) => targetServer.close(resolve))
    await fs.rm(userData, { recursive: true, force: true }).catch(() => {})
  }
}

main().catch((error) => {
  console.error('[browser-demo] failed:', error)
  process.exitCode = 1
})
