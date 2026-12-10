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

async function main() {
  const browser = await chromium.connectOverCDP(process.env.NYX_CDP_URL || 'http://127.0.0.1:9222')
  // The packaged app opens its window immediately with a splash page and only
  // navigates to the backend URL once startup finishes. CDP can be ready for
  // several seconds before that page exists, so poll instead of failing on
  // the first snapshot.
  let page = null
  const deadline = Date.now() + 60_000
  while (!page && Date.now() < deadline) {
    page = browser.contexts()
      .flatMap((context) => context.pages())
      .find((candidate) => candidate.url().startsWith('http://127.0.0.1:')) || null
    if (!page) await new Promise((resolve) => setTimeout(resolve, 500))
  }
  if (!page) throw new Error('Nyx renderer page not found over CDP')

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
