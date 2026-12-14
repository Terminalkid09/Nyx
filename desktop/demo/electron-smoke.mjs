/**
 * Electron smoke test for the source shell.
 *
 * It launches the real `desktop/main.js` with the repo virtualenv on PATH,
 * waits for the backend health gate, captures the window and checks that the
 * renderer loaded the built frontend. The packaged Windows executable requires
 * elevation, so the release job covers that path separately with the installer.
 */
import { _electron as electron } from 'playwright'
import fs from 'node:fs/promises'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const desktopDir = path.resolve(here, '..')
const repoRoot = path.resolve(desktopDir, '..')
const venvScripts = path.join(repoRoot, '.venv315', 'Scripts')
const output = process.env.NYX_ELECTRON_SCREENSHOT || path.join(here, 'screenshots', 'electron-shell.png')

async function main() {
  const userData = await fs.mkdtemp(path.join(os.tmpdir(), 'nyx-electron-smoke-'))
  const env = {
    ...process.env,
    PATH: `${venvScripts}${path.delimiter}${process.env.PATH || ''}`,
    NYX_API_PORT: process.env.NYX_SMOKE_API_PORT || '8237',
    NYX_PROXY_PORT: process.env.NYX_SMOKE_PROXY_PORT || '8238',
  }

  const app = await electron.launch({
    args: ['.', `--user-data-dir=${userData}`],
    cwd: desktopDir,
    env,
    timeout: 120_000,
  })
  try {
    // main.js opens a small loading window first and closes it once the
    // backend is healthy. firstWindow() can return that one, so wait for the
    // real http://127.0.0.1:<port> document instead.
    let page = null
    const deadline = Date.now() + 120_000
    while (!page && Date.now() < deadline) {
      for (const candidate of app.windows()) {
        if (candidate.url().startsWith('http://127.0.0.1:')) {
          page = candidate
          break
        }
      }
      if (!page) await new Promise((resolve) => setTimeout(resolve, 500))
    }
    if (!page) throw new Error('Nyx main window did not load')
    await page.getByText('Dashboard', { exact: true }).first().waitFor({ timeout: 120_000 })
    const skipTour = page.getByText('Skip Tour')
    if (await skipTour.isVisible().catch(() => false)) {
      await skipTour.click()
      await page.waitForTimeout(300)
    }
    await page.screenshot({ path: output })
    const info = await app.evaluate(async ({ app: electronApp }) => ({
      packaged: electronApp.isPackaged,
      version: electronApp.getVersion(),
      userData: electronApp.getPath('userData'),
    }))
    console.log(`[electron] ${JSON.stringify(info)}`)
    console.log(`[electron] wrote ${output}`)
  } finally {
    await app.close()
    await fs.rm(userData, { recursive: true, force: true }).catch(() => {})
  }
}

main().catch((error) => {
  console.error('[electron] failed:', error)
  process.exitCode = 1
})
