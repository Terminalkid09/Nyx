/**
 * Guided Nyx tour, recorded from the real Electron app.
 *
 * Run: cd desktop && npm run demo:tour
 *      cd desktop && npm run demo:quick
 *
 * The tour starts the deliberately vulnerable local target and the real app
 * (backend + mitmproxy + Electron). It does not mock API responses. Every
 * module is shown for several seconds with an on-screen caption, and one
 * screenshot is saved per module under docs/assets/demo/tour/.
 *
 * The default cut is roughly three minutes. `--quick` produces the one-minute
 * overview used on the README.
 */
import fs from 'node:fs/promises'
import http from 'node:http'
import path from 'node:path'
import {
  DEFAULT_SESSION_ID,
  configureEngagement,
  freePort,
  gotoRoute,
  launchApp,
  repoRoot,
  screenshot,
  startTarget,
  waitFor,
} from '../e2e/harness.mjs'

const quick = process.argv.includes('--quick')
const outputDir = path.join(repoRoot, 'docs', 'assets', 'demo', 'tour')
const videoPath = path.join(
  repoRoot,
  'docs',
  'assets',
  'demo',
  quick ? 'nyx-quick.webm' : 'nyx-tour.webm',
)

const hold = (app, ms) => app.page.waitForTimeout(ms)

async function caption(app, title, detail) {
  await app.page.evaluate(
    ({ heading, body }) => {
      let el = document.getElementById('nyx-demo-caption')
      if (!el) {
        el = document.createElement('div')
        el.id = 'nyx-demo-caption'
        el.style.cssText = [
          'position:fixed', 'left:50%', 'bottom:22px', 'transform:translateX(-50%)',
          'z-index:2147483647', 'pointer-events:none', 'max-width:min(880px,92vw)',
          'background:rgba(3,7,18,.92)', 'border:1px solid rgba(139,92,246,.55)',
          'box-shadow:0 12px 38px rgba(0,0,0,.55)', 'border-radius:14px',
          'padding:13px 20px', 'color:#e5e7eb',
          'font:14px/1.35 Inter,system-ui,Segoe UI,sans-serif',
        ].join(';')
      }
      el.innerHTML = `
        <div style="font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:#a78bfa;margin-bottom:4px">${heading}</div>
        <div style="font-size:16px;font-weight:600;color:#f8fafc;margin-bottom:3px">${body}</div>
        <div style="font-size:11px;color:#94a3b8">Nyx 2.0 · authorized testing only</div>`
    },
    { heading: title, body: detail },
  )
}

async function shot(app, name) {
  await fs.mkdir(outputDir, { recursive: true })
  return screenshot(app.page, path.join(outputDir, `${name}.png`))
}

async function screen(app, route, expected, title, detail, ms = 3_000, name = null) {
  await gotoRoute(app, route)
  await app.page.getByText(expected, { exact: false }).first().waitFor({ timeout: 30_000 })
  await caption(app, title, detail)
  if (name) await shot(app, name)
  await hold(app, ms)
}

async function webviewEval(app, script) {
  return app.page.evaluate(async (code) => {
    // BrowserPanel keeps one <webview> per tab, hidden with display:none.
    // Always address the visible tab; the first webview is often a stale tab.
    const views = [...document.querySelectorAll('webview')]
    const view = views.find((candidate) => candidate.style.display !== 'none' && candidate.offsetWidth > 0) || views[0]
    if (!view) return undefined
    try { return await view.executeJavaScript(code) } catch { return undefined }
  }, script)
}

async function webviewReady(app, url) {
  await waitFor(async () => {
    const state = await webviewEval(app, '({ href: location.href, ready: document.readyState })')
    return state?.href === url && state.ready === 'complete'
  }, 30_000, 200, `webview ${url}`)
}

function proxyGet(app, url) {
  return new Promise((resolve) => {
    const request = http.request({
      host: '127.0.0.1',
      port: app.proxyPort,
      method: 'GET',
      path: `${new URL(url).pathname}${new URL(url).search}`,
      headers: { Host: new URL(url).host },
    }, (response) => {
      response.resume()
      response.on('end', resolve)
    })
    request.on('error', (error) => {
      console.error(`[tour] proxy request failed: ${error.message}`)
      resolve()
    })
    request.end()
  })
}

async function navigateBrowser(app, url) {
  const address = app.page.getByLabel('Browser address')
  await address.waitFor({ timeout: 20_000 })
  await address.fill(url)
  await address.press('Enter')
  await webviewReady(app, url)
}

async function openBrowser(app, url) {
  // Mount the tab with its URL already set. Opening a blank about:blank tab
  // first made the recording flash a full white webview before the target
  // painted.
  await gotoRoute(app, `/workbench?tool=browser&url=${encodeURIComponent(url)}`)
  const address = app.page.getByLabel('Browser address')
  await address.waitFor({ timeout: 20_000 })
  // The first call mounts the tab with this URL. Later calls reuse the live
  // BrowserPanel, whose initial URL is only read on mount, so navigate the
  // existing tab explicitly when it points somewhere else.
  if (await address.inputValue() !== url) await navigateBrowser(app, url)
  try {
    await webviewReady(app, url)
  } catch (error) {
    console.error('[tour] browser did not settle:', {
      address: await address.inputValue().catch(() => '<unreadable>'),
      webviews: await app.page.locator('webview').count().catch(() => -1),
      state: await webviewEval(app, '({ href: location.href, ready: document.readyState })').catch(() => null),
    })
    throw error
  }
}

async function main() {
  const targetPort = await freePort(8099)
  const target = await startTarget(targetPort)
  // Video capture is optional: CI can run the same tour without recording when
  // the hosted runner cannot attach Playwright's recorder to the hidden window.
  const recordVideo = process.env.NYX_TOUR_NO_VIDEO !== '1'
  const app = await launchApp({ recordVideo, width: 1280, height: 720 })
  let externalRoe = null
  let interceptorRule = null
  let matchRule = null
  let pendingSlow = null

  try {
    await fs.mkdir(outputDir, { recursive: true })
    await configureEngagement(app.api, target.target)

    // Wait for the dashboard's first data load. launchApp only proves the
    // shell is up; screenshotting before the stats arrive makes the opening
    // seconds look like the page is flashing between loading states.
    await app.page.getByText('Auto-refresh 8s').first().waitFor({ timeout: 30_000 }).catch(() => {})

    // Real external target for the Repeater segment. The local RoE only covers
    // the lab, so add a separate signed profile instead of widening it.
    await app.api('POST', '/api/scope/', {
      session_id: DEFAULT_SESSION_ID, name: 'Tour testfire', rule_type: 'include',
      pattern: 'testfire.net', is_regex: false, match_domain: true,
      protocols: [], order: 1,
    })
    externalRoe = await app.api('POST', '/api/roe', {
      name: 'Tour testfire external', targets: ['testfire.net'], exclusions: [], max_rps: 2,
    }).catch(() => null)
    // ── 00 · Opening ───────────────────────────────────────────────────────
    await caption(app, '00 · Welcome', 'Nyx 2.0 — one workbench for capture, testing and evidence')
    await shot(app, '00-dashboard')
    await hold(app, quick ? 2_000 : 3_000)

    // Capture a few real local requests first. They feed History, Repeater and
    // Intruder with the same records an operator would see.
    await openBrowser(app, `${target.target}/`)
    for (const page of ['/search?q=shoes', '/product?id=1']) {
      await navigateBrowser(app, `${target.target}${page}`)
    }
    await waitFor(async () => {
      const history = await app.api('GET', '/api/workbench/history?per_page=50')
      return history.items.some((item) => item.url === `${target.target}/product?id=1`)
    }, 20_000, 250, 'local target in history')

    // ── 01 · Workbench history ─────────────────────────────────────────────
    await gotoRoute(app, '/workbench?tool=history')
    await app.page.getByText('Traffic history').waitFor({ timeout: 30_000 })
    await app.page.locator('button[data-index="0"]').first().waitFor({ timeout: 20_000 })
    await app.page.locator('button[data-index="0"]').first().click()
    await app.page.getByText('Headers', { exact: true }).first().waitFor({ timeout: 10_000 }).catch(() => {})
    await caption(app, '01 · Workbench', 'One history for browser, proxy, Repeater, Intruder and Scanner traffic')
    await shot(app, '01-history')
    await hold(app, quick ? 2_000 : 3_000)

    // ── 02 · Docked browser ────────────────────────────────────────────────
    await openBrowser(app, `${target.target}/`)
    await caption(app, '02 · Docked browser', 'The page is loaded through the Nyx proxy — badge PROXIED, source=browser')
    await shot(app, '02-browser')
    await hold(app, quick ? 2_000 : 3_000)

    // ── 03 · Repeater ──────────────────────────────────────────────────────
    await gotoRoute(app, '/workbench?tool=repeater')
    const repeaterUrl = app.page.getByPlaceholder('target.com/api/endpoint')
    await repeaterUrl.waitFor({ timeout: 20_000 })
    const schemeSelect = app.page.locator('select').filter({ has: app.page.locator('option[value="http"]') }).first()
    await schemeSelect.selectOption('http')
    await repeaterUrl.fill(`${new URL(target.target).host}/search?q=shoes`)
    await app.page.getByRole('button', { name: 'Send', exact: true }).click()
    await app.page.getByText('200', { exact: true }).first().waitFor({ timeout: 30_000 }).catch(async (error) => {
      await shot(app, '03-repeater-error')
      throw error
    })
    await caption(app, '03 · Repeater', 'Edit and resend a real request; status, headers, body and timing come back')
    await shot(app, '03-repeater-local')
    await hold(app, quick ? 2_000 : 3_000)

    // Real external URL. Kept after the local request so the video still has a
    // complete Repeater segment if the network is unavailable.
    try {
      await schemeSelect.selectOption('https')
      await repeaterUrl.fill('testfire.net/')
      await app.page.getByRole('button', { name: 'Send', exact: true }).click()
      // The previous local response is still on screen; wait for the send to
      // finish instead of accepting that stale 200.
      await app.page.getByText('Sending request...', { exact: false }).waitFor({ state: 'detached', timeout: 45_000 }).catch(() => {})
      await app.page.getByText('200', { exact: true }).first().waitFor({ timeout: 40_000 })
      await caption(app, '03b · Real target', 'https://testfire.net — a real external target, not a mock')
      await shot(app, '03b-repeater-testfire')
      await hold(app, quick ? 2_000 : 3_000)
    } catch (error) {
      await caption(app, '03b · External target', 'testfire.net was unreachable in this run; local target still shown')
      await shot(app, '03b-external-unavailable')
      await hold(app, quick ? 2_000 : 3_000)
    }

    // ── 04 · Intruder ──────────────────────────────────────────────────────
    if (!quick) {
      await gotoRoute(app, '/workbench?tool=intruder')
      await app.page.getByText('Intruder', { exact: true }).first().waitFor({ timeout: 20_000 })
      await app.page.getByRole('button', { name: /Select a proxied request/ }).click()
      await app.page.getByRole('button', { name: /GET.*\/search/ }).first().click()
      // Other Workbench panels stay mounted after the SPA route change, and
      // their hidden textareas come first in the DOM. Target the visible
      // Request Template textarea instead of the first one in the page.
      const template = app.page.locator('textarea:visible').first()
      const host = new URL(target.target).host
      await template.fill(`GET /search?q=§payload§ HTTP/1.1\r\nHost: ${host}\r\n\r\n`)
      await app.page.getByText('Position Configuration', { exact: false }).first().waitFor({ timeout: 20_000 })
      await app.page.getByText('§payload§', { exact: false }).first().waitFor({ timeout: 10_000 })
      await caption(app, '04 · Intruder', 'Sniper / battering ram / pitchfork / cluster bomb, with grep and extractors')
      await shot(app, '04-intruder-setup')
      await hold(app, quick ? 2_000 : 3_000)
      await waitFor(async () => app.page.getByRole('button', { name: 'Start Fuzz', exact: true }).isEnabled(), 15_000, 200, 'intruder start')
      await app.page.getByRole('button', { name: 'Start Fuzz', exact: true }).click()
      await app.page.getByText('done', { exact: true }).first().waitFor({ timeout: 90_000 })
      await app.page.getByText('baseline:', { exact: false }).first().scrollIntoViewIfNeeded()
      await caption(app, '04b · Intruder results', 'One row per payload: status, length, time, anomalies and grep matches')
      await shot(app, '04b-intruder-results')
      await hold(app, quick ? 2_000 : 3_000)
    }

    // ── 05 · Interceptor ───────────────────────────────────────────────────
    const status = await app.api('GET', '/api/interceptor/status')
    if (!status.enabled) await app.api('POST', '/api/interceptor/toggle')
    interceptorRule = await app.api('POST', '/api/interceptor/rules', {
      name: 'Tour pause', scope: 'request', intercept_on_match: true,
      match_type: 'url', match_pattern: '/slow', is_regex: false, order: 0,
    })
    // Go through the proxy, not the direct Repeater executor: interception is
    // a mitmproxy addon, so a direct request would never be paused.
    pendingSlow = proxyGet(app, `${target.target}/slow?ms=4000&tour=1`)
    const paused = await waitFor(async () => {
      const items = await app.api('GET', '/api/interceptor/paused')
      return items.find((item) => item.url.includes('/slow') && item.url.includes('tour=1'))
    }, 30_000, 200, 'paused request')
    await gotoRoute(app, '/interceptor')
    await app.page.getByText('/slow', { exact: false }).first().waitFor({ timeout: 15_000 })
    await caption(app, '05 · Interceptor', 'A live request is paused; edit URL, method, headers or body before forward')
    await shot(app, '05-interceptor-paused')
    await hold(app, quick ? 2_000 : 3_000)
    await app.api('POST', `/api/interceptor/forward/${paused.id}`, {
      url: `${target.target}/echo?edited=by-interceptor`,
    })
    await pendingSlow
    await caption(app, '05b · Forwarded', 'The edited request reached the target; the pause is visible in the history')
    await shot(app, '05b-interceptor-forwarded')
    await hold(app, quick ? 2_000 : 3_000)
    if ((await app.api('GET', '/api/interceptor/status')).enabled) {
      await app.api('POST', '/api/interceptor/toggle')
    }
    await app.api('DELETE', `/api/interceptor/rules/${interceptorRule.id}`).catch(() => {})

    // ── 06 · Match & Replace ───────────────────────────────────────────────
    matchRule = await app.api('POST', '/api/match-replace/', {
      name: 'Tour rewrite', scope: 'request_body', match_type: 'string',
      match_pattern: 'DEMO_ORIGINAL', replacement: 'DEMO_REWRITTEN',
      is_regex: false, enabled: true, order: 0,
    })
    await openBrowser(app, `${target.target}/`)
    const rewritten = await webviewEval(app, `fetch('/echo', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: 'value=DEMO_ORIGINAL',
    }).then((response) => response.text())`)
    if (!String(rewritten).includes('DEMO_REWRITTEN')) {
      throw new Error('Match & Replace did not rewrite the form body')
    }
    await gotoRoute(app, '/match-replace')
    await app.page.getByText('Tour rewrite', { exact: false }).first().waitFor({ timeout: 20_000 })
    await caption(app, '06 · Match & Replace', 'Rewrite in flight, with a persistent before/after trace for evidence')
    await shot(app, '06-match-replace')
    await hold(app, quick ? 2_000 : 3_000)

    // ── 07 · Scanner and findings ──────────────────────────────────────────
    const sqli = await app.api('POST', '/api/active-scanner/run', {
      base_request: { method: 'GET', url: `${target.target}/product?id=1`, headers: {} },
      target_params: ['id'], checks: ['sqli'], depth: 'fast', session_id: DEFAULT_SESSION_ID,
    })
    const xss = await app.api('POST', '/api/active-scanner/run', {
      base_request: { method: 'GET', url: `${target.target}/search?q=hello`, headers: {} },
      target_params: ['q'], checks: ['xss'], depth: 'fast', session_id: DEFAULT_SESSION_ID,
    })
    if (!sqli.total || !xss.total) throw new Error('scanner did not reproduce SQLi/XSS on the demo target')
    await gotoRoute(app, '/workbench?tool=scanner')
    await app.page.getByText('Active Scanner', { exact: true }).first().waitFor({ timeout: 20_000 })
    await app.page.getByText('Custom URL', { exact: true }).click()
    await app.page.getByPlaceholder('https://example.com/page?param=value').fill(`${target.target}/product?id=1`)
    await caption(app, '07 · Active scanner', 'Query checks plus the multi-location matrix; SQLi and XSS confirmed on the lab')
    await shot(app, '07-scanner-setup')
    await hold(app, quick ? 2_000 : 3_000)
    await gotoRoute(app, '/triage')
    await app.page.getByText('Smart Triage', { exact: true }).first().waitFor({ timeout: 20_000 })
    await app.page.getByText('SQL Injection detected', { exact: false }).first().waitFor({ timeout: 20_000 }).catch(() => {})
    await caption(app, '07b · Findings', 'Findings are persisted with CWE, CVSS, evidence and a retest path')
    await shot(app, '07b-findings')
    await hold(app, quick ? 2_000 : 3_000)

    // ── 08 · WebSocket ─────────────────────────────────────────────────────
    if (!quick) {
      await openBrowser(app, `${target.target}/ws`)
      await waitFor(async () => (await webviewEval(app, 'window.nyxDemoWs?.readyState')) === 1, 20_000, 100, 'ws open')
      await webviewEval(app, "document.getElementById('send-text').click()")
      await waitFor(async () => {
        const messages = await app.api('GET', `/api/ws/messages?session_id=${DEFAULT_SESSION_ID}`)
        return messages.find((message) => message.direction === 'sent' && (message.payload || '').includes('hello from the demo'))
      }, 20_000, 200, 'ws text captured')
      await webviewEval(app, "document.getElementById('send-binary').click()")
      await waitFor(async () => {
        const messages = await app.api('GET', `/api/ws/messages?session_id=${DEFAULT_SESSION_ID}`)
        return messages.some((message) => message.is_binary && message.payload_size === 5)
      }, 20_000, 200, 'ws binary captured')
      await gotoRoute(app, '/ws-messages')
      await app.page.getByText('echo:', { exact: false }).first().waitFor({ timeout: 20_000 }).catch(() => {})
      await caption(app, '08 · WebSocket', 'Text and binary frames are captured; the viewer is read-only evidence')
      await shot(app, '08-websocket-messages')
      await hold(app, quick ? 2_000 : 3_000)

      await app.api('PUT', '/api/interceptor/websocket', { enabled: true, url_pattern: '/ws/echo' })
      await openBrowser(app, `${target.target}/ws`)
      await waitFor(async () => (await webviewEval(app, 'window.nyxDemoWs?.readyState')) === 1, 20_000, 100, 'ws open for pause')
      await webviewEval(app, "document.getElementById('send-text').click()")
      const pausedWs = await waitFor(async () => {
        const items = await app.api('GET', '/api/interceptor/paused')
        return items.find((item) => item.direction === 'ws_sent')
      }, 20_000, 200, 'paused ws frame')
      // Do not navigate to another route here: the paused frame belongs to the
      // live webview socket, and leaving the browser would close it. Edit and
      // forward while the socket is alive, then show the captured evidence.
      await app.api('POST', `/api/interceptor/forward/${pausedWs.id}`, { body: 'websocket-edited-by-tour' })
      await waitFor(async () => (await webviewEval(app, "document.getElementById('log').textContent"))?.includes('websocket-edited-by-tour'), 15_000, 200, 'ws edit echo')
      await caption(app, '08b · WebSocket interception', 'A real frame was paused, replaced and forwarded; the socket stayed open')
      await shot(app, '08b-websocket-edited')
      await hold(app, quick ? 2_000 : 3_000)
      await app.api('PUT', '/api/interceptor/websocket', { enabled: false, url_pattern: '' })
      await gotoRoute(app, '/ws-messages')
      await app.page.getByText('websocket-edited-by-tour', { exact: false }).first().waitFor({ timeout: 15_000 }).catch(() => {})
      await app.page.locator('div.cursor-pointer').last().click()
      await app.page.getByText('websocket-edited-by-tour', { exact: true }).first().waitFor({ timeout: 5_000 }).catch(() => {})
      await caption(app, '08c · Edited frame captured', 'The replacement is persisted with the rest of the frame evidence')
      await shot(app, '08c-websocket-edited-evidence')
      await hold(app, quick ? 2_000 : 3_000)
    }

    // ── 09 · Advanced tools ────────────────────────────────────────────────
    if (!quick) {
      for (const [route, expected, name, title] of [
        ['/verifier', 'Exploit Verifier', '09-verifier', '09 · Verifier'],
        ['/auto-exploit', 'Auto Exploit', '09b-auto-exploit', '09b · Auto Exploit'],
        ['/ab-test', 'A/B Test', '09c-ab-test', '09c · A/B authorization diff'],
        ['/import', 'Import API', '09d-import', '09d · Import API'],
      ]) {
        await gotoRoute(app, route)
        await app.page.getByText(expected, { exact: false }).first().waitFor({ timeout: 20_000 })
        await caption(app, title, 'Advanced tools answer a specific question; they are opt-in, not part of the basic scan')
        await shot(app, name)
        await hold(app, quick ? 2_000 : 3_000)
      }
    }

    // ── 10 · MITM, Network and RoE ─────────────────────────────────────────
    await screen(
      app, '/mitm', 'MITM', '10 · MITM',
      'ARP / DHCP / NDP / DNS / WiFi AP with rollback; QUIC is dropped to force interceptable TCP',
      quick ? 2_000 : 3_000, '10-mitm',
    )
    // Show the AP join panel without starting an AP. Enabling the toggle only
    // reveals the SSID/open/allowlist fields; the radio work needs Linux root.
    const apPanel = app.page.getByText('WiFi AP Mode (no spoofing)', { exact: true }).locator('..')
    await apPanel.getByRole('button', { name: 'ON', exact: true }).click()
    await app.page.getByText('AP SSID (clone one the target knows)').waitFor({ timeout: 10_000 })
    await app.page.getByText('WiFi AP Mode (no spoofing)', { exact: true }).scrollIntoViewIfNeeded()
    await caption(
      app,
      '10a · WiFi AP join',
      'Clone a saved SSID, then the captive portal opens the CA page. Lab-ready: no radio test yet',
    )
    await shot(app, '10a-mitm-ap')
    await hold(app, quick ? 2_000 : 3_000)
    await screen(
      app, '/network', 'Network', '10b · Network',
      'Passive capture, streams, DNS and QUIC summaries, PCAP export',
      quick ? 2_000 : 3_000, '10b-network',
    )
    await screen(
      app, '/roe', 'Rules of Engagement', '11 · Rules of Engagement',
      'Signed targets, exclusions, time window and max RPS; every active probe is checked',
      quick ? 2_000 : 3_000, '11-roe',
    )

    await caption(app, '12 · Evidence', 'Every request, finding and rewrite stays local in SQLite and can be exported')
    await hold(app, quick ? 2_000 : 3_000)
    await gotoRoute(app, '/dashboard')
    await caption(app, 'Nyx 2.0', 'Authorized testing only — scope and RoE are enforced before every probe')
    await hold(app, quick ? 2_000 : 3_000)
  } finally {
    if (externalRoe) await app.api('DELETE', `/api/roe/${externalRoe.id}`).catch(() => {})
    if (matchRule) await app.api('DELETE', `/api/match-replace/${matchRule.id}`).catch(() => {})
    if (interceptorRule) await app.api('DELETE', `/api/interceptor/rules/${interceptorRule.id}`).catch(() => {})
    await app.api('PUT', '/api/interceptor/websocket', { enabled: false, url_pattern: '' }).catch(() => {})
    // Never await a still-paused proxy request here: closing the app releases
    // it, and a rejected promise is already handled.
    pendingSlow?.catch?.(() => {})
    await app.close(videoPath).catch((error) => console.warn('[tour] close failed:', error.message))
    await target.stop()
  }

  console.log(`[tour] ${JSON.stringify({ quick, screenshots: outputDir, video: videoPath })}`)
}

main().catch((error) => {
  console.error('[tour] failed:', error)
  // Do not leave Electron or the local target alive after a failed run: the
  // process would sit on the CI step until the job timeout instead of failing.
  process.exit(1)
})
