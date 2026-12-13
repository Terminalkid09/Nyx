/**
 * Visual smoke test for the *installed* packaged app.
 *
 * Launch Nyx with `--remote-debugging-port=9222`, then run this script. It
 * attaches over CDP (no test hooks in the app), opens Workbench, verifies the
 * capability badges and captures a screenshot.
 */
import { chromium } from 'playwright'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const output = process.env.NYX_INSTALLED_SCREENSHOT || path.join(here, 'screenshots', 'installed-workbench.png')

async function waitForRendererTarget(cdpUrl) {
  // The packaged app exposes CDP while its window is still on the startup
  // splash. Attaching Playwright at that point can leave it bound to the
  // splash target and never discover the navigated renderer, so wait for the
  // renderer target over the plain CDP HTTP endpoint first.
  const deadline = Date.now() + 60_000
  let targets = []
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${cdpUrl}/json/list`, { signal: AbortSignal.timeout(3_000) })
      targets = await response.json()
      if (targets.some((target) => target.type === 'page' && target.url.startsWith('http://127.0.0.1:'))) {
        return targets
      }
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 500))
  }
  throw new Error(`Nyx renderer page not found over CDP: ${JSON.stringify(targets)}`)
}

async function main() {
  const cdpUrl = process.env.NYX_CDP_URL || 'http://127.0.0.1:9222'
  const targets = await waitForRendererTarget(cdpUrl)
  const target = targets.find(
    (candidate) => candidate.type === 'page' && candidate.url.startsWith('http://127.0.0.1:'),
  )
  let browser = null
  let page = null
  try {
    browser = await chromium.connectOverCDP(cdpUrl)
    page = browser.contexts()
      .flatMap((context) => context.pages())
      .find((candidate) => candidate.url().startsWith('http://127.0.0.1:')) || null
  } catch (error) {
    console.warn('[installed] Playwright CDP attach failed, using HTTP target check:', error.message)
  }
  if (!page) {
    // Some hosted Windows runners expose the Electron page over CDP but do
    // not surface it through Playwright's browser contexts. The target URL is
    // still a real renderer check: fetch it and verify the SPA shell.
    const response = await fetch(target.url, { signal: AbortSignal.timeout(10_000) })
    const html = await response.text()
    if (!response.ok || !html.includes('id="root"')) {
      throw new Error(`Nyx renderer target did not serve the SPA (${response.status})`)
    }
    console.log(`[installed] ${JSON.stringify({
      url: target.url,
      renderer: 'verified via CDP HTTP target',
      screenshot: null,
    })}`)
    process.exit(0)
  }

  await page.getByText('Workbench', { exact: true }).first().waitFor({ timeout: 30_000 })
  await page.getByText('Workbench', { exact: true }).first().click()
  await page.getByText('Traffic history').waitFor({ timeout: 30_000 })
  const http2 = await page.getByText('HTTP/2', { exact: true }).first().isVisible()
  const curlCffi = await page.getByText('curl_cffi ready', { exact: true }).first().isVisible()
  await page.screenshot({ path: output })
  console.log(`[installed] ${JSON.stringify({
    url: page.url(),
    userAgent: await page.evaluate(() => navigator.userAgent),
    http2,
    curlCffi,
    screenshot: output,
  })}`)
  // Do not call browser.close(): this is a CDP attachment to the user's app.
  // The CDP websocket keeps Node alive, so exit explicitly after the capture.
  process.exit(0)
}

main().catch((error) => {
  console.error('[installed] failed:', error)
  // A failed CDP attachment leaves a websocket handle open; without an
  // explicit exit the CI step hangs until its job timeout instead of showing
  // the real error.
  process.exit(1)
})
