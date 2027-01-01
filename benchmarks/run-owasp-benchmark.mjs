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
 *   OWASP_LIMIT                optional smoke limit (never report it as a score)
 *   OWASP_LIMIT_PER_CATEGORY   optional per-category smoke limit
 *   OWASP_CATEGORIES           comma-separated category filter for development
 *   OWASP_CONCURRENCY          parallel scanner calls (default 4)
 *   BENCHMARK_OUT              default benchmarks/results/owasp-benchmark.json
 *
 * Hash and cryptography are hybrid: their digest/ciphertext is written to a
 * file that the benchmark does not serve over HTTP, so the adapter supplies the
 * case source to /api/source-scan instead of pretending a DAST probe can see
 * it. The report says so explicitly; the score is not a pure DAST score.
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
  pathtraver: { check: 'path', cwe: 'CWE-22', depth: 'fast', mode: 'dast' },
  sqli: { checks: ['sqli', 'active_sqli_blind'], cwe: 'CWE-89', depth: 'balanced', mode: 'dast' },
  xss: { check: 'xss', cwe: 'CWE-79', depth: 'balanced', mode: 'dast' },
  ldapi: { check: 'ldap', cwe: 'CWE-90', depth: 'balanced', mode: 'dast' },
  xpathi: { check: 'xpath', cwe: 'CWE-643', depth: 'balanced', mode: 'dast' },
  cmdi: { check: 'cmdi', cwe: 'CWE-78', depth: 'balanced', mode: 'dast' },
  securecookie: { check: 'secure_cookie', cwe: 'CWE-614', depth: 'fast', mode: 'dast' },
  // The source-assisted half. The benchmark writes the digest/ciphertext to
  // testfiles/passwordFile.txt and never returns it; a DAST-only result would
  // be a false negative for every one of these cases.
  hash: { source: 'hash', cwe: 'CWE-328', mode: 'hybrid-source' },
  crypto: { source: 'crypto', cwe: 'CWE-327', mode: 'hybrid-source' },
  trustbound: { check: 'trust', cwe: 'CWE-501', depth: 'fast', mode: 'dast' },
  weakrand: { check: 'random', cwe: 'CWE-330', depth: 'fast', mode: 'dast' },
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

async function loadProperties() {
  const file = path.join(root, 'src', 'main', 'resources', 'benchmark.properties')
  const text = await fs.readFile(file, 'utf8').catch(() => '')
  const properties = {}
  for (const line of text.split(/\r?\n/)) {
    const trimmed = line.trim()
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('!')) continue
    const index = trimmed.indexOf('=')
    if (index > 0) {
      properties[trimmed.slice(0, index).trim()] = trimmed.slice(index + 1).trim()
    }
  }
  return properties
}


function sourceInfo(source) {
  // The Benchmark has several input idioms. Reading the source is how the
  // adapter finds the real input; a generic crawl is not a score. Keep the
  // extraction conservative and record the enumeration flags so buildRequest
  // can put the seed in the location the servlet actually reads.
  const rawQuery = /getQueryString\(\)/.test(source)
  const parameter =
    source.match(/getParameter(?:Values)?\("([^"]+)"\)/)?.[1] ||
    source.match(/getTheParameter\("([^"]+)"\)/)?.[1] ||
    source.match(/map\.get\("(BenchmarkTest[^"]*)"\)/)?.[1] ||
    source.match(/String\s+paramval\s*=\s*"([^"]+)"\s*\+\s*"="/)?.[1]
  const header = source.match(/getHeaders?\("([^"]+)"\)/)?.[1]
  const cookie = source.match(/getName\(\)\.equals\("([^"]+)"\)/)?.[1]
  const servletPath = source.match(/@WebServlet\(value = "([^"]+)"\)/)?.[1]
  const headerEnumeration = /getHeaderNames\(\)/.test(source)
  const parameterEnumeration = /getParameterNames\(\)/.test(source)
  const cookieEnumeration = /getCookies\(\)/.test(source) && !cookie
  const streamInput = /getInputStream\(\)|getReader\(\)/.test(source)
  return {
    parameter,
    header,
    cookie,
    servletPath,
    headerEnumeration,
    parameterEnumeration,
    cookieEnumeration,
    streamInput,
    rawQuery,
  }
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
  // Several servlets only accept a value that equals the case name (or use
  // the parameter name as a session key). The case name is a benign input and
  // is exactly what the servlet's own form would submit.
  const baseline = testCase.name

  if (info.streamInput) {
    // getInputStream()/getReader() only see a request body. A GET returns the
    // servlet's "requires a POST" branch before the vulnerable sink runs.
    method = 'POST'
    headers['Content-Type'] = 'text/plain'
    body = baseline
  } else if (info.parameter) {
    if (info.rawQuery) {
      // getQueryString() cases read the URL even for a POST; a form body would
      // never be seen by the servlet.
      url.searchParams.set(info.parameter, baseline)
    } else if (method === 'POST') {
      headers['Content-Type'] = 'application/x-www-form-urlencoded'
      body = `${encodeURIComponent(info.parameter)}=${encodeURIComponent(baseline)}`
    } else {
      url.searchParams.set(info.parameter, baseline)
    }
  } else if (info.header) {
    headers[info.header] = baseline
  } else if (info.cookie) {
    headers.Cookie = `${info.cookie}=${baseline}`
  } else if (info.headerEnumeration) {
    // The servlet iterates getHeaderNames(); an unknown header survives its
    // common-header filter. This is the header the scanner will mutate.
    headers.BenchmarkTest = baseline
  } else if (info.cookieEnumeration) {
    headers.Cookie = `BenchmarkTest=${baseline}`
  } else if (info.parameterEnumeration) {
    if (method === 'POST') {
      headers['Content-Type'] = 'application/x-www-form-urlencoded'
      body = `BenchmarkTest=${encodeURIComponent(baseline)}`
    } else {
      url.searchParams.set('BenchmarkTest', baseline)
    }
  } else if (info.rawQuery) {
    // getQueryString() cases parse the raw query themselves. The parameter is
    // normally the test case name; using "BenchmarkTest" would never match.
    url.searchParams.set(info.parameter || testCase.name, baseline)
  } else {
    // A few cases read a framework value not visible in the source. Give the
    // scanner a conventional parameter rather than inventing a finding.
    url.searchParams.set('BenchmarkTest', baseline)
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

const categoryFilter = (process.env.OWASP_CATEGORIES || '')
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean)
const filtered = categoryFilter.length
  ? cases.filter((item) => categoryFilter.includes(item.category))
  : cases
const perCategoryLimit = Math.max(0, Number(process.env.OWASP_LIMIT_PER_CATEGORY || 0))
let selected = limit > 0 ? filtered.slice(0, limit) : filtered
if (perCategoryLimit > 0) {
  const seen = {}
  selected = selected.filter((item) => {
    seen[item.category] = (seen[item.category] || 0) + 1
    return seen[item.category] <= perCategoryLimit
  })
}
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
const properties = await loadProperties()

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
      // Choose the method from the servlet, not from the landing page. Many
      // Benchmark servlets expose a form on GET and implement the vulnerable
      // sink in doPost; fetching the page and looking for method=post missed
      // every cookie/header/enumeration case whose GET is only a landing page.
      const method = mapping?.source
        ? 'GET'
        : (info.streamInput || /void doPost\(/.test(source)
            ? 'POST'
            : await htmlMethod(new URL(route, baseUrl).toString()))
      const base_request = buildRequest(testCase, info, method)
      const targetParams = info.streamInput
        ? []
        : [info.parameter || info.header || info.cookie || 'BenchmarkTest']
      const injectionPoint = info.streamInput
        ? 'body'
        : (info.parameterEnumeration || info.headerEnumeration || info.cookieEnumeration)
          ? 'name'
          : 'value'
      const result = {
        name: testCase.name,
        category: testCase.category,
        expected_cwe: testCase.cwe,
        vulnerable: testCase.vulnerable,
        covered: Boolean(mapping),
        mode: mapping?.mode || 'uncovered',
        input: info,
        injection: injectionPoint,
        target_params: targetParams,
        method,
        url: base_request.url,
        detected: false,
        findings: [],
        source_hit: null,
        error: null,
        duration_ms: 0,
      }
      const caseStarted = Date.now()
      if (mapping?.source) {
        try {
          const scan = await app.api('POST', '/api/source-scan', {
            files: [{ path: file, content: source, language: 'java' }],
            categories: [mapping.source],
            properties,
          }, { timeout: 30_000 })
          const findings = (scan.findings || []).filter((item) => item.cwe === testCase.cwe)
          result.findings = findings
          result.detected = findings.length > 0
          result.total = scan.total || 0
          result.source_hit = {
            scanned_files: scan.scanned_files || 0,
            total: scan.total || 0,
          }
        } catch (error) {
          result.error = error.message
        }
      } else if (mapping) {
        try {
          const checks = mapping.checks || (mapping.check ? [mapping.check] : [])
          const scan = await app.api('POST', '/api/active-scanner/run', {
            base_request,
            target_params: targetParams,
            checks,
            depth: mapping.depth || 'fast',
            session_id: DEFAULT_SESSION_ID,
          }, { timeout: 120_000 })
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
    Object.entries(categoryMap).map(([category, mapping]) => [
      category,
      Boolean(mapping?.check || mapping?.source),
    ]),
  ),
  modes: Object.fromEntries(
    Object.entries(categoryMap).map(([category, mapping]) => [
      category,
      mapping?.mode || 'uncovered',
    ]),
  ),
  properties_loaded: Object.keys(properties).length,
  limitations: [
    limit > 0 || perCategoryLimit > 0
      ? 'Smoke run limited; not a Benchmark score.'
      : null,
    'hash and crypto are source-assisted: the adapter sends the case source to /api/source-scan because the digest/ciphertext is written to a file that is not served over HTTP. The score is hybrid, not pure DAST.',
    'The remaining categories are DAST and use a benign baseline; TP requires the expected CWE.',
    'TP requires the expected CWE; a different finding on a vulnerable case is not counted as TP.',
    'Path traversal is confirmed when a decoded traversal sequence appears in a file-operation response and the benign control does not. Write-only sinks that echo nothing and paths that do not resolve on the host stay false negatives.',
    'Weak randomness and trust boundary use an observable canary/control; SQLi stored procedures and CMDi environment-array sinks are taint-only and are not claimed as DAST.',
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
