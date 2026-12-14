#!/usr/bin/env node
/**
 * Juice Shop smoke benchmark.
 *
 * This is a real scan, not a mocked result: it launches the Electron shell
 * (the same backend/proxy used by the product), creates a signed engagement
 * scoped to the target, and runs the active SQLi/XSS checks on known Juice
 * Shop input surfaces. It records what Nyx found; it does not claim the whole
 * OWASP Benchmark score.
 *
 *   docker run -d --name nyx-juice -p 3000:3000 bkimminich/juice-shop
 *   node benchmarks/run-juice-shop.mjs
 *
 * Env:
 *   JUICE_URL       default http://127.0.0.1:3000
 *   BENCHMARK_OUT   default benchmarks/results/juice-shop.json
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import {
  DEFAULT_SESSION_ID,
  configureEngagement,
  freePort,
  launchApp,
  startTarget,
} from '../desktop/e2e/harness.mjs'

const baseUrl = (process.env.JUICE_URL || 'http://127.0.0.1:3000').replace(/\/$/, '')
const output = path.resolve(process.env.BENCHMARK_OUT || 'benchmarks/results/juice-shop.json')

const localTarget = await startTarget(await freePort(8190))

const cases = [
  {
    id: 'juice-search-sqli',
    description: 'Product search query is used in a SQL statement',
    method: 'GET',
    url: `${baseUrl}/rest/products/search?q=apple`,
    param: 'q',
    check: 'sqli',
    expectedCwe: 'CWE-89',
    expectDetection: true,
  },
  {
    id: 'juice-search-xss-control',
    description: 'JSON search response is not a reflected HTML sink (negative control)',
    method: 'GET',
    url: `${baseUrl}/rest/products/search?q=apple`,
    param: 'q',
    check: 'xss',
    expectedCwe: 'CWE-79',
    expectDetection: false,
  },
  {
    id: 'local-reflected-xss',
    description: 'Deliberately vulnerable local echo page reflects q into HTML (positive control)',
    method: 'GET',
    url: `${localTarget.target}/search?q=hello`,
    param: 'q',
    check: 'xss',
    expectedCwe: 'CWE-79',
    expectDetection: true,
  },
]

function baseRequest(testCase) {
  return {
    method: testCase.method,
    url: testCase.url,
    headers: {},
    body: '',
    request_headers: {},
    request_body: '',
    response_status: 200,
  }
}

const response = await fetch(baseUrl, { signal: AbortSignal.timeout(10_000) }).catch((error) => {
  console.error(`[benchmark] Juice Shop is not reachable at ${baseUrl}: ${error.message}`)
  process.exit(2)
})
if (!response.ok) {
  console.error(`[benchmark] Juice Shop returned HTTP ${response.status}`)
  process.exit(2)
}

const app = await launchApp()
const started = Date.now()
const results = []

try {
  await configureEngagement(app.api, baseUrl)

  for (const testCase of cases) {
    const caseStarted = Date.now()
    try {
      const scan = await app.api(
        'POST',
        '/api/active-scanner/run',
        {
          base_request: baseRequest(testCase),
          target_params: [testCase.param],
          checks: [testCase.check],
          depth: 'fast',
          session_id: DEFAULT_SESSION_ID,
        },
        { timeout: 180_000 },
      )
      const findings = (scan.results || []).filter((item) => item.cwe === testCase.expectedCwe)
      results.push({
        ...testCase,
        duration_ms: Date.now() - caseStarted,
        findings_count: findings.length,
        detected: findings.length > 0,
        passed: (findings.length > 0) === testCase.expectDetection,
        findings,
      })
      console.log(
        `[benchmark] ${testCase.id}: ${findings.length} ${testCase.expectedCwe} finding(s), ${Date.now() - caseStarted}ms`,
      )
    } catch (error) {
      results.push({
        ...testCase,
        duration_ms: Date.now() - caseStarted,
        detected: false,
        passed: false,
        error: error.message,
        findings: [],
      })
      console.error(`[benchmark] ${testCase.id} failed: ${error.message}`)
    }
  }

  const persisted = await app.api(
    'GET',
    `/api/findings?session_id=${DEFAULT_SESSION_ID}&per_page=100`,
  )
  const report = {
    target: baseUrl,
    positive_control: `${localTarget.target}/search?q=hello`,
    product: 'Nyx',
    version: '2.0.0',
    started_at: new Date(started).toISOString(),
    duration_ms: Date.now() - started,
    cases: results,
    persisted_findings: persisted.total ?? 0,
    limitations: [
      'Two known Juice Shop inputs plus one local positive control, not the full OWASP Benchmark.',
      'A detection is evidence that the check fired; a miss is not proof the product is blind, because the payload/depth may differ.',
      'No Burp or ZAP comparison is recorded in this file.',
    ],
  }
  await fs.mkdir(path.dirname(output), { recursive: true })
  await fs.writeFile(output, JSON.stringify(report, null, 2))
  console.log(`[benchmark] report: ${output}`)
  if (results.some((item) => item.error || !item.passed)) process.exitCode = 1
} finally {
  await app.close().catch(() => {})
  await localTarget.stop().catch(() => {})
}
