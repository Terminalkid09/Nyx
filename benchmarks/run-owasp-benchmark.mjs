#!/usr/bin/env node
/**
 * OWASP Benchmark adapter and scorer.
 *
 * The Benchmark has 2,740 servlets. A generic crawl is not a score: each case
 * takes its input from a query parameter, form field, header or cookie and
 * expects a specific CWE. This adapter reads the case source to find that
 * input, sends a benign request through the real Nyx active-scanner API, and
 * compares the finding with expectedresults-1.2.csv.
 *
 * Unsupported categories are not silently skipped: they are counted as not
 * covered and as false negatives when the case is vulnerable. That is the
 * honest result for a scanner that has no check for the category.
 *
 *   OWASP_BENCHMARK_DIR=.tmp/BenchmarkJava \
 *   OWASP_BASE_URL=https://127.0.0.1:8443 \
 *   node benchmarks/run-owasp-benchmark.mjs
 *
 * Env:
 *   OWASP_LIMIT        optional smoke limit (never report it as a score)
 *   OWASP_CONCURRENCY  parallel scanner calls (default 4)
 *   BENCHMARK_OUT      default benchmarks/results/owasp-benchmark.json
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import {
  DEFAULT_SESSION_ID,
  configureEngagement,
  launchApp,
} from '../desktop/e2e/harness.mjs'

const root = path.resolve(process.env.OWASP_BENCHMARK_DIR || '.tmp/BenchmarkJava')
const baseUrl = (process.env.OWASP_BASE_URL || 'https://127.0.0.1:8443').replace(/\/$/, '')
const output = path.resolve(process.env.BENCHMARK_OUT || 'benchmarks/results/owasp-benchmark.json')
const limit = Number(process.env.OWASP_LIMIT || 0)
const concurrency = Math.max(1, Number(process.env.OWASP_CONCURRENCY || 4))
// The Benchmark ships a self-signed local certificate; the product's scanner
// already disables verification for its own probes. Keep this scoped to this
// local benchmark process, never to a user target.
if (/^https:\/\/(127\.0\.0\.1|localhost)(:|\/)/.test(baseUrl)) {
  process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'
}

const categoryMap = {
  pathtraver: { check: 'path', cwe: 'CWE-22' },
  sqli: { check: 'sqli', cwe: 'CWE-89' },
  xss: { check: 'xss', cwe: 'CWE-79' },
  ldapi: { check: 'ldap', cwe: 'CWE-90' },
  xpathi: { check: 'xpath', cwe: 'CWE-643' },
  cmdi: { check: 'cmdi', cwe: 'CWE-78' },
  securecookie: { check: 'secure_cookie', cwe: 'CWE-614' },
  // Nyx has no active check for these categories yet. Keep them in the
  // denominator so a low score is visible rather than hidden.
  crypto: null,
  hash: null,
  trustbound: null,
  weakrand: null,
}

function parseExpected(csv) {
  return csv
    .split(/\r?\n/)
    .filter((line) => line && !line.startsWith('#'))
    .map((line) => {
      const [name, category, vulnerable, cwe] = line.split(',')
      return { name, category, vulnerable: vulnerable === 'true', cwe: `CWE-${cwe}` }
    })
}

function sourceInfo(source) {
  const parameter = source.match(/getParameter(?:Values)?\("([^"]+)"\)/)?.[1]
  const header = source.match(/getHeaders?\("([^"]+)"\)/)?.[1]
  const cookie = source.match(/getName\(\)\.equals\("([^"]+)"\)/)?.[1]
  const servletPath = source.match(/@WebServlet\(value = "([^"]+)"\)/)?.[1]
  return { parameter, header, cookie, servletPath }
}

function buildRequest(testCase, info, formMethod) {
  const host = new URL(baseUrl)
  const route = info.servletPath
    ? `/benchmark${info.servletPath}`
    : `/benchmark/${testCase.category}-00/${testCase.name}`
  const url = new URL(route, host)
  const headers = {}
  let method = formMethod === 'POST' ? 'POST' : 'GET'
  let body = ''

  if (info.parameter) {
    if (method === 'POST') {
      headers['Content-Type'] = 'application/x-www-form-urlencoded'
      body = `${encodeURIComponent(info.parameter)}=benchmark`
    } else {
      url.searchParams.set(info.parameter, 'benchmark')
    }
  } else if (info.header) {
    headers[info.header] = 'benchmark'
  } else if (info.cookie) {
    headers.Cookie = `${info.cookie}=benchmark`
  } else {
    // A few cases read the raw query string or a framework value. Give the
    // scanner a conventional parameter rather than inventing a finding.
    url.searchParams.set('BenchmarkTest', 'benchmark')
  }

  return {
    method,
    url: url.toString(),
    headers,
    body,
    request_headers: headers,
    request_body: body,
    response_status: 200,
  }
}

async function htmlMethod(url) {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(10_000) })
    const html = await response.text()
    return /<form[^>]+method=["']?post/i.test(html) ? 'POST' : 'GET'
  } catch {
    return 'GET'
  }
}

function score(results) {
  const vulnerable = results.filter((item) => item.vulnerable)
  const safe = results.filter((item) => !item.vulnerable)
  const tp = vulnerable.filter((item) => item.detected).length
  const fn = vulnerable.length - tp
  const fp = safe.filter((item) => item.detected).length
  const tn = safe.length - fp
  const tpr = vulnerable.length ? tp / vulnerable.length : 0
  const fpr = safe.length ? fp / safe.length : 0
  return {
    cases: results.length,
    vulnerable: vulnerable.length,
    safe: safe.length,
    tp,
    fn,
    fp,
    tn,
    tpr,
    fpr,
    score: tpr - fpr,
    score_percent: Math.round((tpr - fpr) * 10000) / 100,
  }
}

const expectedPath = path.join(root, 'expectedresults-1.2.csv')
const csv = await fs.readFile(expectedPath, 'utf8').catch(() => {
  console.error(`[owasp] expectedresults-1.2.csv not found in ${root}`)
  process.exit(2)
})
const cases = parseExpected(csv)
if (!cases.length) {
  console.error('[owasp] no cases parsed')
  process.exit(2)
}

const selected = limit > 0 ? cases.slice(0, limit) : cases
let benchmarkAlive = false
try {
  const response = await fetch(`${baseUrl}/benchmark/`, { signal: AbortSignal.timeout(10_000) })
  benchmarkAlive = response.ok || response.status === 302
} catch {}
if (!benchmarkAlive) {
  console.error(`[owasp] Benchmark is not reachable at ${baseUrl}`)
  console.error('Start it with: cd .tmp/BenchmarkJava && mvn clean package cargo:run -Pdeploy')
  process.exit(2)
}

const app = await launchApp()
const started = Date.now()
const results = []

try {
  await configureEngagement(app.api, baseUrl)
  const testcode = path.join(root, 'src', 'main', 'java', 'org', 'owasp', 'benchmark', 'testcode')
  const work = [...selected]
  let completed = 0

  async function worker() {
    while (work.length) {
      const testCase = work.shift()
      const mapping = categoryMap[testCase.category]
      const file = path.join(testcode, `${testCase.name}.java`)
      const source = await fs.readFile(file, 'utf8').catch(() => '')
      const info = sourceInfo(source)
      const route = info.servletPath
        ? `/benchmark${info.servletPath}`
        : `/benchmark/${testCase.category}-00/${testCase.name}`
      const method = await htmlMethod(new URL(route, baseUrl).toString())
      const base_request = buildRequest(testCase, info, method)
      const result = {
        name: testCase.name,
        category: testCase.category,
        expected_cwe: testCase.cwe,
        vulnerable: testCase.vulnerable,
        covered: !!mapping,
        input: info,
        method,
        url: base_request.url,
        detected: false,
        findings: [],
        error: null,
        duration_ms: 0,
      }
      const caseStarted = Date.now()
      if (mapping) {
        try {
          const scan = await app.api('POST', '/api/active-scanner/run', {
            base_request,
            target_params: [info.parameter || info.header || info.cookie || 'BenchmarkTest'],
            checks: [mapping.check],
            depth: 'fast',
            session_id: DEFAULT_SESSION_ID,
          }, { timeout: 90_000 })
          const findings = (scan.results || []).filter((item) => item.cwe === testCase.cwe)
          result.findings = findings
          result.detected = findings.length > 0
          result.total = scan.total || 0
        } catch (error) {
          result.error = error.message
        }
      }
      result.duration_ms = Date.now() - caseStarted
      results.push(result)
      completed += 1
      if (completed % 25 === 0 || completed === selected.length) {
        console.log(`[owasp] ${completed}/${selected.length} cases, ${Math.round((Date.now() - started) / 1000)}s`)
      }
    }
  }

  await Promise.all(Array.from({ length: Math.min(concurrency, selected.length) }, () => worker()))
} finally {
  // A full run leaves the Electron shell with queued CDP work; never let a
  // shutdown hang discard thousands of already-collected cases.
  await Promise.race([
    app.close().catch(() => {}),
    new Promise((resolve) => setTimeout(resolve, 15_000)),
  ])
}

const byCategory = {}
for (const result of results) {
  byCategory[result.category] ||= []
  byCategory[result.category].push(result)
}
const summary = score(results)
const report = {
  benchmark: 'OWASP Benchmark 1.2',
  target: baseUrl,
  benchmark_dir: root,
  product: 'Nyx',
  version: '2.0.0',
  started_at: new Date(started).toISOString(),
  duration_ms: Date.now() - started,
  limited: limit > 0 ? limit : null,
  concurrency,
  cases: results,
  summary,
  by_category: Object.fromEntries(
    Object.entries(byCategory).map(([category, items]) => [category, score(items)]),
  ),
  coverage: Object.fromEntries(
    Object.entries(categoryMap).map(([category, mapping]) => [category, !!mapping]),
  ),
  limitations: [
    limit > 0 ? `Smoke run limited to ${limit} cases; not a Benchmark score.` : null,
    'Unsupported categories are counted as not covered and as false negatives when vulnerable.',
    'TP requires the expected CWE; a different finding on a vulnerable case is not counted as TP.',
    'The adapter uses a benign baseline and lets the active scanner generate payloads; it is not an upstream ZAP/Burp adapter.',
  ].filter(Boolean),
}
await fs.mkdir(path.dirname(output), { recursive: true })
await fs.writeFile(output, JSON.stringify(report, null, 2))
console.log(`[owasp] score=${summary.score_percent}% tpr=${(summary.tpr * 100).toFixed(2)}% fpr=${(summary.fpr * 100).toFixed(2)}% cases=${summary.cases}`)
console.log(`[owasp] report: ${output}`)
if (limit > 0) console.log('[owasp] limited run: do not publish this as a Benchmark score')
// The CDP attachment can keep a handle alive after close; the report is on
// disk at this point, so exit deliberately instead of hanging CI.
process.exit(0)
