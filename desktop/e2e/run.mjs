/**
 * Real Electron E2E suite.
 *
 * Run: cd desktop && npm run e2e
 *
 * It starts the local vulnerable target, launches the real Electron shell
 * (which spawns the real FastAPI backend and mitmproxy), and asserts:
 *   - the app/backend version and per-window token gate
 *   - every sidebar route renders without the error boundary
 *   - browser -> proxy -> unified history capture
 *   - Repeater round trip
 *   - SQLi/XSS active scanner detection
 *   - crawler discovery, Site Map directory discovery, Attack Path graph,
 *     Intruder job, recommendations and report generation
 *   - differential verifier, PoC executor, terminal hand-off, A/B IDOR and OpenAPI import
 *   - Match & Replace rewrite + persisted trace
 *   - HTTP request interception with an edited forward
 *   - WebSocket text/binary capture and frame interception
 *   - signed scope/RoE rejection and the QUIC support matrix
 *
 * External testfire.net checks are attempted but reported as skipped when the
 * network is unavailable; they are not used to hide a product failure.
 */
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import fs from 'node:fs/promises'
import path from 'node:path'
import {
  DEFAULT_SESSION_ID,
  configureEngagement,
  freePort,
  gotoRoute,
  here,
  launchApp,
  screenshot,
  startOpenWrtEmulator,
  startTarget,
  waitFor,
} from './harness.mjs'
import { routeSmoke } from './routes.mjs'

const artifacts = process.env.NYX_E2E_ARTIFACTS || path.join(here, 'artifacts')
const results = []
const skipped = []

function record(name, detail = '') {
  results.push({ name, detail })
  console.log(`[e2e] PASS ${name}${detail ? ` — ${detail}` : ''}`)
}

function skip(name, reason) {
  skipped.push({ name, reason })
  console.log(`[e2e] SKIP ${name} — ${reason}`)
}

function parseJson(text) {
  try { return JSON.parse(text) } catch { return null }
}

async function curlProxy(app, url, { method = 'GET', data, headers = {}, timeout = 30_000 } = {}) {
  const args = ['-sS', '--noproxy', '', '-x', `http://127.0.0.1:${app.proxyPort}`, '-X', method, url]
  for (const [key, value] of Object.entries(headers)) args.push('-H', `${key}: ${value}`)
  if (data !== undefined) args.push('--data', data)
  args.push('--max-time', String(Math.ceil(timeout / 1000)))
  return new Promise((resolve, reject) => {
    const child = spawn('curl', args, { windowsHide: true })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', (chunk) => { stdout += chunk.toString() })
    child.stderr.on('data', (chunk) => { stderr += chunk.toString() })
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(new Error(`curl timed out for ${url}`))
    }, timeout)
    child.on('error', reject)
    child.on('exit', (code) => {
      clearTimeout(timer)
      if (code !== 0) reject(new Error(`curl ${url} exited ${code}: ${stderr.slice(0, 300)}`))
      else resolve({ body: stdout, stderr })
    })
    return { child, promise: null }
  })
}

async function curlProxyInBackground(app, url, options = {}) {
  const args = ['-sS', '--noproxy', '', '-x', `http://127.0.0.1:${app.proxyPort}`, '-X', options.method || 'GET', url]
  for (const [key, value] of Object.entries(options.headers || {})) args.push('-H', `${key}: ${value}`)
  if (options.data !== undefined) args.push('--data', options.data)
  const child = spawn('curl', args, { windowsHide: true })
  let stdout = ''
  let stderr = ''
  child.stdout.on('data', (chunk) => { stdout += chunk.toString() })
  child.stderr.on('data', (chunk) => { stderr += chunk.toString() })
  const done = new Promise((resolve) => child.on('exit', () => resolve({ body: stdout, stderr })))
  return { child, done }
}

async function webviewEval(app, script) {
  // Evaluate in the docked <webview>. Playwright does not reliably await a
  // nested promise returned by webview.executeJavaScript from waitForFunction,
  // so callers poll this from Node instead of using page.waitForFunction.
  return app.page.evaluate(async (code) => {
    // BrowserPanel keeps one <webview> per tab, hidden with display:none.
    // The first element is often a stale tab, so use the visible one.
    const views = [...document.querySelectorAll('webview')]
    const view = views.find((candidate) => candidate.style.display !== 'none' && candidate.offsetWidth > 0) || views[0]
    if (!view) return undefined
    try { return await view.executeJavaScript(code) } catch { return undefined }
  }, script)
}

async function main() {
  const targetPort = process.env.NYX_E2E_TARGET_PORT || await freePort(8099)
  const target = await startTarget(targetPort)
  const app = await launchApp()
  let roe
  let failed = false
  const cleanup = []

  try {
    assert.equal(app.version, '2.0.0', 'desktop version')
    const version = await app.api('GET', '/api/version')
    assert.equal(version.version, '2.0.0')
    assert.equal(version.name, 'nyx')
    record('version endpoint matches the packaged desktop version', `v${version.version}`)

    const capabilities = await app.api('GET', '/api/workbench/capabilities')
    assert.equal(capabilities.http2, true)
    assert.ok(capabilities.sources.includes('browser'))
    record('executor advertises HTTP/2 and the browser source')

    const childToken = await app.page.evaluate(() => window.nyxDesktop?.getSessionToken?.())
    assert.ok(childToken, 'renderer must receive a child token')
    assert.notEqual(childToken, app.token, 'renderer must not hold the boot token')
    const childStatus = await app.api('GET', '/api/session-tokens/status')
    assert.ok(Number(childStatus.active_children) >= 1)
    const invalid = await fetch(`${app.base}/api/session-tokens/status`, {
      headers: { 'X-Nyx-Token': 'definitely-not-a-token' },
    })
    assert.equal(invalid.status, 403)
    record('per-window token: renderer gets a child, boot token stays in main', `children=${childStatus.active_children}`)

    roe = await configureEngagement(app.api, target.target)
    assert.equal(roe.signature_valid, true)
    assert.equal(roe.active, true)
    record('signed RoE profile created', roe.name)

    const outOfScope = await fetch(`${app.base}/api/repeater/send`, {
      method: 'POST',
      headers: { 'X-Nyx-Token': app.token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ method: 'GET', url: 'http://example.com/', session_id: DEFAULT_SESSION_ID }),
    })
    assert.equal(outOfScope.status, 403)
    const excluded = await fetch(`${app.base}/api/repeater/send`, {
      method: 'POST',
      headers: { 'X-Nyx-Token': app.token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ method: 'GET', url: `${target.target}/blocked`, session_id: DEFAULT_SESSION_ID }),
    })
    assert.equal(excluded.status, 403)
    record('scope and RoE fail closed for out-of-scope and excluded URLs')

    // ── UI smoke: every sidebar screen must render, not the error boundary ──
    // The startup wizard is intentionally absent: the dashboard is the entry
    // point and docs/DEMO.md explains how to use Nyx.
    const initialBody = await app.page.locator('body').innerText()
    assert.ok(!initialBody.includes('Welcome to Nyx'), 'startup onboarding is still present')

    for (const [route, expected] of routeSmoke) {
      await gotoRoute(app, route)
      // Pages are lazy-loaded; wait for the screen's own text instead of
      // sampling the body while React is still resolving the chunk. Use the
      // visible body text, not a locator: a hidden previous panel can match
      // the same word and make the assertion race the route transition.
      await app.page.waitForFunction(
        (needle) => (document.body.innerText || '').includes(needle),
        expected,
        { timeout: 20_000 },
      )
      const text = await app.page.locator('body').innerText()
      assert.ok(!text.includes('Something went wrong'), `${route} hit the error boundary`)
      assert.ok(!text.includes('Failed to load Dashboard'), `${route} failed to load`)
      assert.ok(text.includes(expected), `${route} did not show "${expected}"`)

      // Workspace tabs show human labels, never raw paths such as /ws-messages.
      const workspaceNav = await app.page.getByRole('navigation', { name: 'Open workspaces' }).innerText()
      for (const [path] of routeSmoke) {
        const cleanPath = path.split('?')[0]
        assert.ok(!workspaceNav.includes(cleanPath), `raw workspace path is shown: ${cleanPath}`)
      }
    }
    // Open the WebSocket messages route and check that its tab uses the
    // human label instead of the raw route path.
    await gotoRoute(app, '/ws-messages')
    await app.page.getByText('WebSocket Messages', { exact: true }).first().waitFor({ timeout: 20_000 })
    const workspaceNav = await app.page.getByRole('navigation', { name: 'Open workspaces' }).innerText()
    assert.ok(workspaceNav.includes('WebSocket Messages'), 'WebSocket tab label is missing')
    assert.ok(!workspaceNav.includes('/ws-messages'), 'raw workspace path is shown')
    record('all sidebar routes render', `${routeSmoke.length} routes`)

    // ── Browser -> proxy -> unified history ────────────────────────────────
    await gotoRoute(app, '/workbench?tool=browser')
    const address = app.page.getByLabel('Browser address')
    await address.waitFor({ timeout: 30_000 })
    const browserUrl = `${target.target}/search?q=browser-e2e`
    await address.fill(browserUrl)
    await address.press('Enter')
    try {
      await waitFor(async () => {
        const state = await webviewEval(app, '({ href: location.href, ready: document.readyState })')
        return state?.href === browserUrl && state.ready === 'complete'
      }, 60_000, 250, 'browser page load')
    } catch (error) {
      const webviews = await app.page.evaluate(() => [...document.querySelectorAll('webview')].map((view) => {
        let href = null
        try { href = view.getURL?.() ?? null } catch {}
        return { display: view.style.display, width: view.offsetWidth, src: view.src, href }
      })).catch(() => null)
      console.error('[e2e] browser diagnostics:', {
        address: await address.inputValue().catch(() => '<unreadable>'),
        webviews,
        state: await webviewEval(app, '({ href: location.href, ready: document.readyState })').catch(() => null),
        body: (await app.page.locator('body').innerText().catch(() => '')).slice(-600),
      })
      throw error
    }
    const browserRecord = await waitFor(async () => {
      const history = await app.api('GET', '/api/workbench/history?per_page=100')
      return history.items.find((item) => item.url === browserUrl && item.response_status === 200)
    }, 30_000, 250, 'browser history row')
    assert.equal(browserRecord.source, 'browser')
    const proxied = app.page.getByText('PROXIED', { exact: true })
    assert.equal(await proxied.count(), 1)
    await screenshot(app.page, path.join(artifacts, '01-browser-capture.png'))
    cleanup.push(['browser history', () => null])
    record('docked browser is proxied and tagged source=browser', browserUrl)

    // ── WebSocket capture + interception ───────────────────────────────────
    const wsUrl = `${target.target}/ws`
    await address.fill(wsUrl)
    await address.press('Enter')
    await waitFor(async () => {
      const state = await webviewEval(app, '({ href: location.href, ready: document.readyState })')
      return state?.href === wsUrl && state.ready === 'complete'
    }, 30_000, 250, 'WebSocket page load')
    await waitFor(async () => (await webviewEval(app, 'window.nyxDemoWs?.readyState')) === 1, 20_000, 100, 'WebSocket open')
    await webviewEval(app, "document.getElementById('send-text').click()")
    const wsText = await waitFor(async () => {
      const messages = await app.api('GET', `/api/ws/messages?session_id=${DEFAULT_SESSION_ID}`)
      return messages.find((message) =>
        message.direction === 'sent' && !message.is_binary &&
        (message.payload || '').includes('hello from the demo'),
      )
    }, 20_000, 250, 'captured WebSocket text')
    assert.equal(wsText.direction, 'sent')
    await webviewEval(app, "document.getElementById('send-binary').click()")
    await waitFor(async () => {
      const messages = await app.api('GET', `/api/ws/messages?session_id=${DEFAULT_SESSION_ID}`)
      return messages.some((message) => message.is_binary && message.payload_size === 5)
    }, 20_000, 250, 'captured WebSocket binary')
    record('WebSocket text and binary frames captured')

    await app.api('PUT', '/api/interceptor/websocket', { enabled: true, url_pattern: '/ws/echo' })
    await webviewEval(app, "document.getElementById('send-text').click()")
    const pausedWs = await waitFor(async () => {
      const paused = await app.api('GET', '/api/interceptor/paused')
      return paused.find((item) => item.direction?.startsWith('ws_'))
    }, 20_000, 200, 'paused WebSocket frame')
    assert.equal(pausedWs.body_encoding, 'text')
    await app.api('POST', `/api/interceptor/forward/${pausedWs.id}`, { body: 'websocket-edited-by-e2e' })
    await waitFor(async () =>
      (await webviewEval(app, "document.getElementById('log').textContent"))?.includes('websocket-edited-by-e2e'),
    20_000, 200, 'edited WebSocket frame echoed')
    await app.api('PUT', '/api/interceptor/websocket', { enabled: false, url_pattern: '' })
    record('WebSocket frame paused, edited and forwarded', 'websocket-edited-by-e2e')

    await gotoRoute(app, '/ws-messages')
    await app.page.getByText('echo:', { exact: false }).first().waitFor({ timeout: 20_000 }).catch(() => {})
    await screenshot(app.page, path.join(artifacts, '02-websocket-messages.png'))

    // ── Repeater UI round trip ─────────────────────────────────────────────
    await gotoRoute(app, '/workbench?tool=repeater')
    const urlInput = app.page.getByPlaceholder('target.com/api/endpoint')
    await urlInput.fill(`${new URL(target.target).host}/search?q=repeater-e2e`)
    await app.page.getByRole('button', { name: 'Send', exact: true }).click()
    await app.page.getByText('Response Headers', { exact: true }).first().waitFor({ timeout: 30_000 })
    await screenshot(app.page, path.join(artifacts, '03-repeater-response.png'))
    record('Repeater sent a real request and rendered the response')

    // ── Shared handoff: history record -> Verifier ─────────────────────────
    const handoff = await waitFor(async () => {
      const page = await app.api('GET', `/api/workbench/history?session_id=${DEFAULT_SESSION_ID}&search=repeater-e2e&per_page=10`)
      return page.total > 0 ? page.items[0] : null
    }, 20_000, 250, 'Repeater history record')
    await gotoRoute(app, '/workbench?tool=history')
    const searchBox = app.page.getByPlaceholder('host or path')
    await searchBox.fill('repeater-e2e')
    await searchBox.press('Enter')
    const handoffRow = app.page.locator('button[data-index="0"]').first()
    await handoffRow.waitFor({ timeout: 20_000 })
    await handoffRow.click()
    await app.page.getByText(handoff.url, { exact: true }).first().waitFor({ state: 'attached', timeout: 10_000 })
    await app.page.getByLabel('Send request to another tool').click()
    await app.page.getByRole('menuitem', { name: 'Exploit Verifier' }).click()
    const verifierUrl = app.page.getByPlaceholder('https://target.test/api/items?id=1')
    await verifierUrl.waitFor({ timeout: 10_000 })
    assert.equal(await verifierUrl.inputValue(), handoff.url)
    record('History request handed to Exploit Verifier without copy-paste')

    // ── Scanner: SQLi and XSS ──────────────────────────────────────────────
    const sqli = await app.api('POST', '/api/active-scanner/run', {
      base_request: {
        method: 'GET', url: `${target.target}/product?id=1`, headers: {}, body: '',
        request_headers: {}, request_body: '', response_status: 200,
      },
      target_params: ['id'],
      checks: ['sqli'],
      depth: 'fast',
      session_id: DEFAULT_SESSION_ID,
    })
    assert.ok(sqli.results.some((result) => result.cwe === 'CWE-89'), 'SQLi finding')
    const xss = await app.api('POST', '/api/active-scanner/run', {
      base_request: {
        method: 'GET', url: `${target.target}/search?q=hello`, headers: {}, body: '',
        request_headers: {}, request_body: '', response_status: 200,
      },
      target_params: ['q'],
      checks: ['xss'],
      depth: 'fast',
      session_id: DEFAULT_SESSION_ID,
    })
    assert.ok(xss.results.some((result) => result.cwe === 'CWE-79'), 'XSS finding')
    record('active scanner confirmed SQLi and reflected XSS', `sqli=${sqli.total} xss=${xss.total}`)

    const findings = await app.api('GET', `/api/findings?session_id=${DEFAULT_SESSION_ID}&per_page=100`)
    assert.ok(findings.total >= 2, 'findings persisted')
    await gotoRoute(app, '/scanner')
    await screenshot(app.page, path.join(artifacts, '04-findings.png'))

    // ── Crawler: real links and forms, not only a rendered route ──────────
    const crawl = await app.api('POST', '/api/crawler/start', {
      start_url: `${target.target}/`,
      max_depth: 1,
      max_pages: 8,
      respect_robots_txt: true,
      session_id: DEFAULT_SESSION_ID,
    })
    const crawlDone = await waitFor(async () => {
      const job = await app.api('GET', `/api/crawler/status/${crawl.id}`)
      return ['completed', 'stopped', 'failed'].includes(job.status) ? job : null
    }, 120_000, 500, 'crawler job')
    assert.equal(crawlDone.status, 'completed', `crawler status ${crawlDone.status}`)
    assert.ok(crawlDone.discovered_urls.length >= 3, 'crawler discovered fewer than three URLs')
    assert.ok(
      crawlDone.discovered_urls.some((url) => url.includes('/product')),
      'crawler did not discover the product links',
    )
    assert.ok(crawlDone.forms_found.length >= 1, 'crawler did not extract the search form')
    record('Crawler discovered live links and forms', `${crawlDone.discovered_urls.length} URLs, ${crawlDone.forms_found.length} forms`)

    // ── Site Map: captured tree + a real directory-discovery run ──────────
    await gotoRoute(app, '/sitemap')
    await app.page.getByText('Site Map', { exact: true }).first().waitFor({ timeout: 20_000 })
    await app.page.getByText(/\d+ paths · \d+ hits/).first().waitFor({ timeout: 20_000 })
    await screenshot(app.page, path.join(artifacts, '07-sitemap.png'))

    await app.page.getByRole('button', { name: 'Discover', exact: true }).click()
    await app.page.getByText('Directory discovery', { exact: false }).waitFor({ timeout: 10_000 })
    const catalog = await app.api('GET', '/api/wordlists/')
    const discoveryWordlist = catalog.items.find((item) => item.path.endsWith('content_discovery.txt'))
    assert.ok(discoveryWordlist, 'content_discovery.txt is missing from the wordlist catalog')
    await app.page.waitForFunction(
      () => Array.from(document.querySelectorAll('select option')).some((option) =>
        (option.textContent || '').includes('content_discovery')),
      undefined,
      { timeout: 20_000 },
    )
    await app.page.locator('select').last().selectOption(discoveryWordlist.path)
    await app.page.getByRole('button', { name: 'Start discovery' }).click()
    await waitFor(async () => {
      const body = await app.page.locator('body').innerText()
      return /\bpaths found\b/.test(body) || /discovery status failed/i.test(body)
    }, 60_000, 500, 'directory discovery results')
    const siteMapBody = await app.page.locator('body').innerText()
    assert.ok(!/discovery status failed/i.test(siteMapBody), 'directory discovery failed')
    assert.match(siteMapBody, /(\d+) paths found/, 'directory discovery returned no paths')
    await screenshot(app.page, path.join(artifacts, '08-sitemap-discovery.png'))
    record(
      'Site Map ran directory discovery and listed real paths',
      siteMapBody.match(/(\d+) paths found/)?.[1] + ' paths',
    )

    // ── Attack Path: the stored findings must render as a graph ────────────
    await gotoRoute(app, '/attack-path')
    await app.page.getByText('Attack Path', { exact: true }).first().waitFor({ timeout: 20_000 })
    const attackGraph = app.page.locator('svg[aria-label="Attack path graph"]')
    await attackGraph.waitFor({ timeout: 30_000 })
    let graphNodes = await attackGraph.locator('g[role="button"]').count()
    const graphEdges = await attackGraph.locator('path[marker-end]').count()
    assert.ok(graphNodes >= 2, `attack path has only ${graphNodes} node(s)`)
    assert.ok(graphEdges >= 1, `attack path has only ${graphEdges} edge(s)`)
    await attackGraph.locator('g[role="button"]').first().click()
    await app.page.getByText('Selected finding', { exact: false }).first().waitFor({ timeout: 10_000 })
    await screenshot(app.page, path.join(artifacts, '09-attack-path.png'))
    record('Attack Path rendered the stored findings as a graph', `${graphNodes} nodes, ${graphEdges} edges`)

    // ── Intruder: a real job with a bundled wordlist ───────────────────────
    const baseRequestId = findings.items?.[0]?.request_id || browserRecord.request_id || browserRecord.id
    assert.ok(baseRequestId, 'a base request id is required for the Intruder job')
    const fuzz = await app.api('POST', '/api/fuzzer/jobs', {
      session_id: DEFAULT_SESSION_ID,
      base_request_id: baseRequestId,
      request_template: `GET /search?q=§q§ HTTP/1.1\r\nHost: ${new URL(target.target).host}\r\n\r\n`,
      attack_type: 'sniper',
      positions: [{ name: 'q', wordlist_path: 'xss.txt', processors: [] }],
      grep_matches: [],
      extractors: [],
      rate_limit_rps: 20,
      options: {},
    })
    const fuzzDone = await waitFor(async () => {
      const job = await app.api('GET', `/api/fuzzer/jobs/${fuzz.id}`)
      return ['done', 'failed', 'cancelled'].includes(job.status) ? job : null
    }, 90_000, 500, 'Intruder job')
    assert.equal(fuzzDone.status, 'done', `Intruder status ${fuzzDone.status}`)
    assert.ok(fuzzDone.completed_requests > 0, 'Intruder completed no requests')
    record('Intruder ran a real wordlist job', `${fuzzDone.completed_requests}/${fuzzDone.total_requests} requests`)

    // ── Recommendations: why/confidence/prefill and a real execute action ──
    const recs = await waitFor(async () => {
      const body = await app.api('GET', '/api/recommendations?limit=50')
      return body.recommendations?.length > 0 ? body : null
    }, 30_000, 250, 'recommendations from findings')
    const recommendation = recs.recommendations[0]
    assert.ok(recommendation.why, 'recommendation has no explanation')
    assert.equal(typeof recommendation.confidence, 'number')
    assert.ok(recommendation.limits, 'recommendation has no limits')
    assert.ok(recommendation.prefill, 'recommendation has no prefill')
    const recAction = await app.api('POST', '/api/recommendations/execute', { rec_id: recommendation.id })
    assert.ok(recAction.action?.redirect, 'recommendation execute returned no redirect')
    assert.ok(recAction.action?.params?.url, 'recommendation execute returned no target URL')
    record('Recommendations explain themselves and prefill the target tool', recommendation.rule_id)

    // ── Reporter: a real report from the stored findings ───────────────────
    const report = await app.api(
      'POST',
      `/api/reports/generate?session_id=${DEFAULT_SESSION_ID}&format=json`,
    )
    assert.ok(Array.isArray(report.findings), 'report JSON has no findings array')
    assert.ok(report.findings.length >= 2, 'report contains fewer findings than the scanner stored')
    record('Reporter generated a JSON report from stored findings', `${report.findings.length} findings`)

    // ── Terminal hand-off: the script is generated, not executed ──────────
    const terminalHandoff = await app.api('POST', '/api/auto-exploit/handoff', {
      finding: { cwe: 'CWE-89', title: 'SQL Injection', url: `${target.target}/product?id=1`, param: 'id', location: 'query' },
      url: `${target.target}/product?id=1`,
      param: 'id',
      session_id: DEFAULT_SESSION_ID,
    })
    assert.ok(terminalHandoff.filename, 'hand-off has no filename')
    assert.ok(terminalHandoff.content.includes('NYX_TARGET'), 'hand-off script has no target variable')
    assert.ok(terminalHandoff.content.includes('nyx-inject'), 'hand-off script has no injection helper')
    assert.ok(!terminalHandoff.content.includes('\nnyx-inject '), 'hand-off must not auto-execute the helper')
    assert.equal(terminalHandoff.interactive, true, 'hand-off is not interactive')
    assert.ok(terminalHandoff.mode, 'hand-off has no interactive mode')
    assert.match(terminalHandoff.content, /Read-Host|read -r line/, 'hand-off has no console loop')
    assert.match(terminalHandoff.signature, /^[a-f0-9]{64}$/, 'hand-off is not signed for the desktop bridge')
    record('Auto Exploit generated a signed interactive system-terminal hand-off', `${terminalHandoff.shell}/${terminalHandoff.mode}`)

    // ── Verifier / PoC / A-B / import ──────────────────────────────────────
    const verdict = await app.api('POST', '/api/auto-exploit/verify', {
      url: `${target.target}/product?id=1`,
      method: 'GET',
      headers: {},
      param: 'id',
      payload: "'",
      session_id: DEFAULT_SESSION_ID,
    })
    assert.equal(verdict.verdict, 'confirmed')
    assert.ok(verdict.signals.includes('status_changed'))
    record('differential verifier confirmed the SQLi baseline delta')

    const poc = await app.api('POST', '/api/auto-exploit/execute', {
      finding: { cwe: 'CWE-89', title: 'SQL Injection', url: `${target.target}/product?id=1`, location: 'query' },
      url: `${target.target}/product?id=1`,
      param: 'id',
      session_id: DEFAULT_SESSION_ID,
      timeout: 8,
    }, { timeout: 90_000 })
    assert.equal(poc.vulnerable, true)
    assert.equal(poc.confirmed, true)
    assert.ok(poc.steps.some((step) => step.method === 'GET'))
    record('Auto Exploit executed real GET probes and confirmed SQLi', `${poc.probe_count} probes`)

    const ab = await app.api('POST', '/api/ab-test/run', {
      url: `${target.target}/api/users/2`,
      identity_a: { name: 'alice', headers: { Cookie: 'session=alice' } },
      identity_b: { name: 'bob', headers: { Cookie: 'session=bob' } },
      anonymous: true,
      session_id: DEFAULT_SESSION_ID,
    })
    assert.equal(ab.verdict, 'suspected_idor')
    assert.ok(ab.samples.length >= 3)
    record('A/B replay flagged the synthetic IDOR across two identities + anonymous')

    const imported = await app.api('POST', '/api/import/openapi', {
      document: JSON.stringify({
        openapi: '3.0.0',
        info: { title: 'Acme API', version: '1.0' },
        servers: [{ url: target.target }],
        paths: {
          '/api/users/{id}': {
            get: {
              parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'integer' } }],
            },
          },
        },
      }),
    })
    assert.equal(imported.endpoint_count, 1)
    assert.ok(imported.warnings.some((warning) => warning.code === 'unauthenticated_operation'))
    record('OpenAPI import produced an endpoint inventory with warnings')

    // ── Match & Replace ────────────────────────────────────────────────────
    await app.api('DELETE', '/api/match-replace/trace').catch(() => {})
    const mrRule = await app.api('POST', '/api/match-replace/', {
      name: 'E2E rewrite',
      scope: 'request_body',
      match_type: 'string',
      match_pattern: 'E2E_ORIGINAL',
      replacement: 'E2E_REWRITTEN',
      is_regex: false,
      enabled: true,
      order: 0,
    })
    cleanup.push(['M&R rule', () => app.api('DELETE', `/api/match-replace/${mrRule.id}`).catch(() => {})])
    const mrResponse = await curlProxy(app, `${target.target}/echo`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      data: 'value=E2E_ORIGINAL',
    })
    assert.ok(mrResponse.body.includes('E2E_REWRITTEN'), 'rewritten request body reached the target')
    const trace = await waitFor(async () => {
      const body = await app.api('GET', '/api/match-replace/trace?limit=50')
      return body.items.find((item) => item.rule === 'E2E rewrite')
    }, 15_000, 250, 'Match & Replace trace')
    assert.ok(trace.changes.some((change) => change.after.includes('E2E_REWRITTEN')))
    await gotoRoute(app, '/match-replace')
    await app.page.getByText('E2E rewrite', { exact: false }).first().waitFor({ timeout: 20_000 })
    await screenshot(app.page, path.join(artifacts, '05-match-replace-trace.png'))
    record('Match & Replace rewrote form traffic and persisted the trace')

    // ── HTTP interception with an edited forward ───────────────────────────
    const existing = await app.api('GET', '/api/interceptor/status')
    if (!existing.enabled) await app.api('POST', '/api/interceptor/toggle')
    const interceptRule = await app.api('POST', '/api/interceptor/rules', {
      name: 'E2E slow request',
      scope: 'request',
      intercept_on_match: true,
      match_type: 'url',
      match_pattern: '/slow?e2e=1',
      is_regex: false,
      order: 0,
    })
    cleanup.push(['interceptor rule', () => app.api('DELETE', `/api/interceptor/rules/${interceptRule.id}`).catch(() => {})])
    const pending = await curlProxyInBackground(app, `${target.target}/slow?ms=1&e2e=1`)
    const paused = await waitFor(async () => {
      const items = await app.api('GET', '/api/interceptor/paused')
      return items.find((item) => item.url.includes('/slow?ms=1&e2e=1'))
    }, 20_000, 200, 'paused HTTP request')
    await gotoRoute(app, '/interceptor')
    await app.page.getByText('/slow?ms=1&e2e=1', { exact: false }).first().waitFor({ timeout: 10_000 }).catch(() => {})
    await screenshot(app.page, path.join(artifacts, '06-interceptor-paused.png'))
    await app.api('POST', `/api/interceptor/forward/${paused.id}`, { url: `${target.target}/echo?marker=intercepted` })
    const forwarded = await pending.done
    assert.equal(parseJson(forwarded.body)?.path, '/echo?marker=intercepted')
    // The default catch-all rule is enabled independently; leave HTTP
    // interception off so later external requests cannot hang on it.
    if ((await app.api('GET', '/api/interceptor/status')).enabled) {
      await app.api('POST', '/api/interceptor/toggle')
    }
    record('HTTP request paused, URL edited and forwarded')

    // ── QUIC / protocol matrix ─────────────────────────────────────────────
    const quic = await app.api('GET', '/api/mitm/quic')
    assert.equal(quic.mode, 'drop')
    assert.deepEqual(quic.targets, [])
    record('QUIC support matrix: drop mode is the default and HTTP/3 is not decrypted')

    // ── Remote interception: real UI + real OpenWrt SSH provider ───────────
    const openwrt = await startOpenWrtEmulator()
    cleanup.push(['OpenWrt emulator', () => openwrt.stop()])
    const remoteScope = await app.api('POST', '/api/remote-interception/scope', {
      session_id: DEFAULT_SESSION_ID,
      name: 'E2E remote include',
      rule_type: 'include',
      cidr: '198.51.100.0/24',
      ports: [80, 443],
      protocols: ['tcp'],
      enabled: true,
      order: 0,
    })
    cleanup.push(['remote scope rule', () => app.api('DELETE', `/api/remote-interception/scope/${remoteScope.id}`).catch(() => {})])
    const networkRoe = await app.api('POST', '/api/remote-interception/roe', {
      name: 'E2E signed network RoE',
      targets: ['198.51.100.0/24'],
      exclusions: [],
      ports: [80, 443],
      protocols: ['tcp'],
      max_peers: 2,
      max_sessions: 2,
    })
    cleanup.push(['network RoE', () => app.api('DELETE', `/api/remote-interception/roe/${networkRoe.id}`).catch(() => {})])
    assert.equal(networkRoe.signature_valid, true)
    assert.equal(networkRoe.active, true)
    assert.equal((await app.api('GET', `/api/remote-interception/scope?session_id=${DEFAULT_SESSION_ID}`)).rules.length >= 1, true)

    const routerProfile = await app.api('POST', '/api/remote-interception/routers', {
      name: 'e2e-router',
      host: '127.0.0.1',
      port: openwrt.port,
      username: openwrt.username,
      host_key: openwrt.host_key,
      password: openwrt.password,
    })
    cleanup.push(['router profile', () => app.api('DELETE', '/api/remote-interception/routers/e2e-router').catch(() => {})])
    assert.equal(routerProfile.auth_mode, 'password')
    assert.ok(!JSON.stringify(routerProfile).includes(openwrt.password), 'router password leaked in profile response')
    assert.ok(!JSON.stringify(routerProfile).includes('host_key'), 'host key should not be echoed by list metadata')
    const routerCaps = await app.api('POST', '/api/remote-interception/routers/e2e-router/capabilities')
    assert.equal(routerCaps.supported, true)
    assert.equal(routerCaps.redirect, true)
    assert.equal(routerCaps.span, true)
    assert.equal(routerCaps.release, '24.10.0')
    record('OpenWrt router profile stored with pinned host key and capabilities detected', `OpenWrt ${routerCaps.release}`)

    await gotoRoute(app, '/remote-interception')
    await app.page.getByRole('heading', { name: 'Remote Interception', exact: true }).waitFor({ timeout: 20_000 })
    await app.page.getByLabel('Provider', { exact: true }).locator('option[value="openwrt"]').waitFor({ state: 'attached', timeout: 20_000 })
    const unsupportedNote = app.page.getByTestId('provider-unsupported')
    if (await unsupportedNote.isVisible().catch(() => false)) {
      assert.ok((await unsupportedNote.innerText()).includes('Unsupported on this host'))
    }
    await app.page.getByLabel('Provider', { exact: true }).selectOption('openwrt')
    await app.page.getByLabel('Router profile', { exact: true }).locator('option[value="e2e-router"]').waitFor({ state: 'attached', timeout: 20_000 })
    await app.page
      .getByLabel('Network RoE profile', { exact: true })
      .locator(`option[value="${networkRoe.id}"]`)
      .waitFor({ state: 'attached', timeout: 20_000 })
    await app.page.getByLabel('Network RoE profile', { exact: true }).selectOption(networkRoe.id)
    await app.page.getByLabel('Targets', { exact: true }).fill('198.51.100.10/32')
    await app.page.getByLabel('Ports', { exact: true }).fill('80,443')
    await app.page.getByRole('checkbox', { name: 'TCP', exact: true }).check()
    await app.page.getByLabel('Router profile', { exact: true }).selectOption('e2e-router')
    await app.page.getByLabel('Mode', { exact: true }).selectOption('redirect')
    await app.page.getByLabel('LAN interface', { exact: true }).fill('br-lan')
    await app.page.getByLabel('Nyx endpoint', { exact: true }).fill('192.0.2.50')
    await app.page.getByLabel('Redirect port', { exact: true }).fill('8082')
    await app.page.getByRole('button', { name: 'Start Remote Interception', exact: true }).click()
    const activeRemote = await waitFor(async () => {
      const status = await app.api('GET', `/api/remote-interception/status?provider_id=openwrt&session_id=${DEFAULT_SESSION_ID}`)
      return status.state === 'active' && status.active ? status : null
    }, 60_000, 250, 'OpenWrt remote interception active')
    cleanup.push(['remote session stop', async () => {
      try {
        await app.api('POST', '/api/remote-interception/stop', {
          session_id: DEFAULT_SESSION_ID,
          provider_id: 'openwrt',
          remote_session_id: activeRemote.remote_session_id,
          reason: 'e2e cleanup',
        })
      } catch {}
    }])
    assert.ok(activeRemote.targets.includes('198.51.100.10/32'))
    assert.equal(activeRemote.capabilities.mode, 'redirect')
    assert.equal(activeRemote.capabilities.router_ref, 'e2e-router')
    assert.equal(activeRemote.capabilities.kill_switch, true)
    await app.page.waitForFunction(
      () => (document.querySelector('[data-testid="remote-status-state"]')?.textContent || '').trim() === 'active',
      undefined,
      { timeout: 20_000 },
    )
    await app.page.getByRole('button', { name: 'Stop Remote Interception', exact: true }).waitFor({ timeout: 20_000 })
    const remoteSessions = await app.api('GET', `/api/remote-interception/sessions?session_id=${DEFAULT_SESSION_ID}`)
    const activeSessionItem = remoteSessions.sessions.find((item) => item.id === activeRemote.remote_session_id)
    assert.ok(activeSessionItem, 'active remote session missing from /sessions')
    assert.equal(activeSessionItem.status, 'active')
    assert.equal(activeSessionItem.provider_config.mode, 'redirect')
    assert.equal(activeSessionItem.provider_config.router_ref, 'e2e-router')
    assert.ok(!JSON.stringify(activeSessionItem).includes(openwrt.password), 'router password leaked in session list')
    await screenshot(app.page, path.join(artifacts, '10-remote-interception.png'))

    await app.page.getByRole('button', { name: 'Stop Remote Interception', exact: true }).click()
    const stoppedRemote = await waitFor(async () => {
      const status = await app.api('GET', `/api/remote-interception/status?provider_id=openwrt&session_id=${DEFAULT_SESSION_ID}`)
      return ['stopped', 'idle'].includes(status.state) && !status.active ? status : null
    }, 30_000, 250, 'OpenWrt remote interception stopped')
    assert.equal(stoppedRemote.rollback_pending, false)
    await app.page.waitForFunction(
      () => ['stopped', 'idle'].includes((document.querySelector('[data-testid="remote-status-state"]')?.textContent || '').trim()),
      undefined,
      { timeout: 20_000 },
    )
    const stoppedSessions = await app.api('GET', `/api/remote-interception/sessions?session_id=${DEFAULT_SESSION_ID}`)
    const stoppedItem = stoppedSessions.sessions.find((item) => item.id === activeRemote.remote_session_id)
    assert.equal(stoppedItem.status, 'stopped')
    assert.ok(stoppedItem.journal.length > 0, 'rollback journal is empty after stop')
    assert.ok(stoppedItem.journal.every((step) => step.status === 'reverted'), 'router rollback left steps behind')
    assert.equal(openwrt.child.exitCode, null, 'OpenWrt emulator exited unexpectedly')
    record(
      'Remote interception started and stopped through the real Electron UI',
      `provider=openwrt session=${activeRemote.remote_session_id}`,
    )

    // ── Optional external testfire.net HTTP/2 check ────────────────────────
    let externalRoe = null
    try {
      await app.api('POST', '/api/scope/', {
        session_id: DEFAULT_SESSION_ID,
        name: 'Testfire external',
        rule_type: 'include',
        pattern: 'testfire.net',
        is_regex: false,
        match_domain: true,
        protocols: [],
        order: 1,
      })
      // The engagement RoE authorizes only the local target. Add a second
      // signed profile for testfire.net; active profiles are evaluated as a
      // union, so the local profile stays in force.
      externalRoe = await app.api('POST', '/api/roe', {
        name: 'E2E testfire external',
        targets: ['testfire.net'],
        exclusions: [],
        max_rps: 2,
      })
      const external = await app.api('POST', '/api/repeater/send', {
        method: 'GET',
        url: 'https://testfire.net/',
        headers: {},
        session_id: DEFAULT_SESSION_ID,
        timeout: 20,
      }, { timeout: 30_000 })
      assert.ok([200, 301, 302].includes(external.status))
      record('external testfire.net request', `HTTP ${external.status} ${external.http_version || ''}`)
    } catch (error) {
      skip('external testfire.net HTTP/2 check', error.message)
    } finally {
      if (externalRoe) await app.api('DELETE', `/api/roe/${externalRoe.id}`).catch(() => {})
    }

    // ── RoE/scope cleanup assertions ───────────────────────────────────────
    await app.api('POST', `/api/roe/${roe.id}/deactivate`)
    const withoutRoe = await app.api('POST', '/api/repeater/send', {
      method: 'GET',
      url: `${target.target}/health`,
      headers: {},
      session_id: DEFAULT_SESSION_ID,
    })
    assert.equal(withoutRoe.status, 200)
    record('RoE deactivation is live and does not restart the tool')
  } catch (error) {
    failed = true
    console.error('[e2e] FAIL:', error)
    console.error(`::error title=Electron E2E failed::${String(error?.message || error).replace(/\r?\n/g, ' ').slice(0, 900)}`)
  } finally {
    for (const [, fn] of cleanup.reverse()) {
      try { await fn() } catch {}
    }
    try { await app.close() } catch (error) { console.error('[e2e] app close failed:', error.message) }
    await target.stop()
  }

  const summary = {
    passed: results.length,
    skipped,
    failed,
    artifacts,
  }
  console.log(`[e2e] ${JSON.stringify(summary)}`)
  if (failed) process.exitCode = 1
}

main().catch((error) => {
  console.error('[e2e] fatal:', error)
  process.exitCode = 1
})
