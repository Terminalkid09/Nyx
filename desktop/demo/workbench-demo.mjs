/**
 * Deterministic UI demo for the workbench.
 *
 * It runs against `vite preview` and mocks the API at the network layer, so a
 * release job can produce the same screenshots without a backend, a database,
 * or a live target. The mocks are intentionally close to real payloads: a
 * screenshot that only proves the route exists is not useful documentation.
 */
import { chromium } from 'playwright'
import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const here = path.dirname(fileURLToPath(import.meta.url))
const outputDir = process.env.NYX_DEMO_OUT || path.join(here, 'screenshots')
const baseURL = process.env.NYX_DEMO_URL || 'http://127.0.0.1:4173'
const sessionId = '00000000-0000-0000-0000-000000000001'

const sources = ['proxy', 'repeater', 'scanner', 'browser', 'intruder']
const statuses = [200, 302, 403, 500, 201]
const paths = [
  '/api/orders?limit=20',
  '/account/settings',
  '/search?q=nyx',
  '/login',
  '/api/v1/coupons/apply',
  '/admin/users',
  '/product/42/reviews',
  '/checkout',
]

function record(index) {
  const method = index % 3 === 0 ? 'POST' : 'GET'
  const pathname = paths[index % paths.length]
  const status = statuses[index % statuses.length]
  return {
    id: `rec-${index}`,
    session_id: sessionId,
    timestamp: new Date(Date.UTC(2026, 11, 7, 14, 32, 0) - index * 47_000).toISOString(),
    method,
    url: `https://shop.acme.test${pathname}`,
    host: 'shop.acme.test',
    path: pathname.split('?')[0],
    query: pathname.includes('?') ? pathname.split('?')[1] : '',
    scheme: 'https',
    port: 443,
    source: sources[index % sources.length],
    parent_id: index === 3 ? 'rec-1' : null,
    http_version: 'HTTP/2',
    response_http_version: 'HTTP/2',
    request_headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0.0.0',
      Accept: 'application/json, text/plain, */*',
      'Content-Type': method === 'POST' ? 'application/json' : 'application/x-www-form-urlencoded',
      'X-Requested-With': 'XMLHttpRequest',
    },
    request_body: method === 'POST' ? '{"coupon":"NYX10","quantity":2}' : null,
    raw_request: `${method} ${pathname} HTTP/2\r\nHost: shop.acme.test\r\nUser-Agent: Mozilla/5.0 Chrome/131.0.0.0\r\nAccept: application/json\r\n\r\n${method === 'POST' ? '{"coupon":"NYX10","quantity":2}' : ''}`,
    response_status: status,
    response_reason: status === 200 ? 'OK' : status === 302 ? 'Found' : status === 403 ? 'Forbidden' : status === 500 ? 'Internal Server Error' : 'Created',
    response_headers: {
      'content-type': 'application/json; charset=utf-8',
      server: 'nginx',
      'x-trace-id': `trace-${index}`,
      'set-cookie': index === 2 ? 'session=redacted; HttpOnly; Secure' : '',
    },
    response_body: status < 400 ? '{"ok":true,"items":[]}' : '{"error":"request rejected"}',
    raw_response: `HTTP/2 ${status} OK\r\ncontent-type: application/json\r\n\r\n{"ok":true}`,
    response_content_type: 'application/json',
    response_size_bytes: 1200 + index * 31,
    response_time_ms: 18 + (index % 9) * 13,
    redirect_chain: [],
    set_cookie: index === 2 ? ['session=redacted; HttpOnly; Secure'] : [],
    timing: { total_ms: 18 + (index % 9) * 13 },
    proxy_used: null,
    tls_alpn: 'h2',
    is_flagged: index === 2 || index === 4,
    tags: index === 2 ? ['auth'] : [],
    api_type: pathname.startsWith('/api') ? 'REST' : null,
    tls_version: 'TLSv1.3',
    notes: null,
  }
}

const records = Array.from({ length: 48 }, (_, index) => record(index))

const stealth = {
  profile: 'balanced',
  available_profiles: {
    off: { min_interval_ms: 0, jitter_ms: 0, rotate_headers: false, adaptive_backoff: false, description: 'No shaping; Nyx identifies itself.' },
    balanced: { min_interval_ms: 50, jitter_ms: 150, rotate_headers: true, adaptive_backoff: true, description: 'Default. Small per-host spacing with jitter and browser headers.' },
    paranoid: { min_interval_ms: 400, jitter_ms: 800, rotate_headers: true, adaptive_backoff: true, description: 'Slow, irregular probing for monitored targets.' },
  },
  stats: { requests_paced: 184, sleep_seconds: 22.4, blocked_responses: 3, backoffs: 3, header_sets: 181 },
  hosts_tracked: 2,
  ua_client_hints: 4,
  browser_profiles: 6,
}

const previewHeaders = {
  'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
  'Sec-CH-UA': '"Chromium";v="131", "Not_A Brand";v="24", "Google Chrome";v="131"',
  'Sec-CH-UA-Mobile': '?0',
  'Sec-CH-UA-Platform': '"Windows"',
  Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
  'Accept-Language': 'en-US,en;q=0.9',
}

function json(route, body, status = 200) {
  return route.fulfill({
    status,
    contentType: 'application/json',
    body: JSON.stringify(body),
  })
}

async function installMocks(page) {
  await page.addInitScript(() => {
    localStorage.setItem('nyx_onboarding_complete', 'true')
  })
  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url())
    const pathname = url.pathname

    if (pathname === '/api/workbench/history') {
      const pageNumber = Number(url.searchParams.get('page') || '1')
      const perPage = Number(url.searchParams.get('per_page') || '250')
      return json(route, {
        items: records.slice((pageNumber - 1) * perPage, pageNumber * perPage),
        total: 1284,
        page: pageNumber,
        per_page: perPage,
      })
    }
    if (pathname === '/api/workbench/capabilities') {
      return json(route, {
        httpx: true,
        curl_cffi: true,
        http2: true,
        tls_impersonation: true,
        max_body_bytes: 10485760,
        sources,
      })
    }
    if (pathname === '/api/repeater/send') {
      return json(route, {
        record_id: 'rec-demo-repeater',
        status: 200,
        reason: 'OK',
        headers: {
          'content-type': 'application/json; charset=utf-8',
          server: 'nginx',
          'x-trace-id': 'trace-repeater-demo',
        },
        body: JSON.stringify({ ok: true, order: { id: 4821, status: 'paid' }, items: [] }, null, 2),
        body_encoding: 'text',
        content_type: 'application/json',
        size_bytes: 92,
        http_version: 'HTTP/2',
        time_ms: 34,
        redirect_chain: [],
        set_cookie: [],
        cookies: {},
        tls: { version: 'TLSv1.3', cipher: 'TLS_AES_128_GCM_SHA256', alpn: 'h2' },
        timing: { total_ms: 34 },
        error: null,
        error_kind: null,
        backend: 'curl_cffi',
        raw_request: 'GET /api/orders?limit=20 HTTP/2\nHost: shop.acme.test\n\n',
        raw_response: 'HTTP/2 200 OK\ncontent-type: application/json\n\n{"ok":true}',
      })
    }
    if (pathname === '/api/stealth/preview') {
      return json(route, { profile: 'balanced', headers: previewHeaders, added: previewHeaders })
    }
    if (pathname === '/api/stealth') {
      return json(route, stealth)
    }
    if (pathname === '/api/sessions') {
      return json(route, [{ id: sessionId, name: 'ACME external assessment', created_at: '2026-12-07T09:00:00Z' }])
    }
    if (pathname === '/api/settings/') {
      return json(route, {
        proxy: { host: '127.0.0.1', port: 8080, mode: 'regular' },
        api_host: '127.0.0.1',
        api_port: 8000,
      })
    }
    if (
      pathname === '/api/repeater/tabs' ||
      pathname === '/api/findings' ||
      pathname === '/api/proxy/requests'
    ) {
      return json(route, [])
    }
    if (pathname === '/api/proxy/capture' || pathname === '/api/proxy/status') {
      return json(route, { capture_active: false, tls_mitm: true })
    }
    return json(route, {})
  })
}

// The demo has no backend, so the WS reconnect banner is expected noise.
// addStyleTag must run after each navigation, not once before the first one.
const HIDE_WS_BANNER = '[data-testid="ws-banner"] { display: none !important; }'

async function open(page, pathname) {
  await page.goto(`${baseURL}${pathname}`, { waitUntil: 'domcontentloaded' })
  await page.addStyleTag({ content: HIDE_WS_BANNER })
}

async function screenshot(page, name) {
  const target = path.join(outputDir, `${name}.png`)
  await page.screenshot({ path: target })
  console.log(`[demo] wrote ${target}`)
}

async function main() {
  await fs.mkdir(outputDir, { recursive: true })
  const browser = await chromium.launch()
  const context = await browser.newContext({
    viewport: { width: 1440, height: 1000 },
    deviceScaleFactor: 1,
    colorScheme: 'dark',
  })
  const page = await context.newPage()
  page.on('pageerror', (error) => console.error('[demo] page error:', error.message))
  page.on('console', (message) => {
    if (message.type() === 'error') console.error('[demo] console:', message.text())
  })
  await installMocks(page)

  try {
    await open(page, '/workbench?tool=history')
    await page.getByText('Traffic history').waitFor({ timeout: 20_000 })
    await page.getByText('shop.acme.test').first().waitFor()
    await page.getByText('shop.acme.test').first().click()
    await page.getByText('Repeater', { exact: true }).first().waitFor()
    await screenshot(page, 'workbench-history')

    await open(
      page,
      `/workbench?tool=repeater&url=${encodeURIComponent('https://shop.acme.test/api/orders?limit=20')}`,
    )
    await page.getByText('Repeater', { exact: true }).first().waitFor({ timeout: 20_000 })
    await page.getByRole('button', { name: 'Send' }).click()
    await page.getByText('200', { exact: true }).waitFor({ timeout: 10_000 })
    await page.getByText('Response Headers').waitFor({ timeout: 10_000 })
    await screenshot(page, 'workbench-repeater')

    await open(page, '/settings')
    await page.getByText('Scan Stealth').waitFor({ timeout: 20_000 })
    await page.getByRole('button', { name: 'Preview headers' }).click()
    await page.getByText('Sec-CH-UA', { exact: false }).first().waitFor()
    await screenshot(page, 'settings-stealth-preview')
  } catch (error) {
    await screenshot(page, 'demo-failure').catch(() => {})
    console.error('[demo] page text:\n', await page.locator('body').innerText().catch(() => '(unavailable)'))
    throw error
  } finally {
    await browser.close()
  }
}

main().catch((error) => {
  console.error('[demo] failed:', error)
  process.exitCode = 1
})
