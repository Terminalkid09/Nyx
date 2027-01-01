#!/usr/bin/env node
/**
 * Real-shell soak test.
 *
 * Unlike the E2E suite, this runs for minutes and watches for leaks, crashes
 * and stuck screens while cycling through every shipped route. The six-hour run
 * is the release gate and must visit every route and probe every component API.
 * CI runs a shorter smoke because hosted jobs are capped.
 *
 *   NYX_SOAK_MINUTES=15 npm run soak
 *   NYX_SOAK_MINUTES=360 npm run soak   # 6 hours, release gate
 *   NYX_SOAK_MINUTES=4320 npm run soak  # optional 72-hour extended run
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  freePort,
  gotoRoute,
  launchApp,
  startTarget,
} from '../e2e/harness.mjs'
import { routeSmoke } from '../e2e/routes.mjs'

const here = path.dirname(fileURLToPath(import.meta.url))
const minutes = Number(process.env.NYX_SOAK_MINUTES || 15)
const intervalMs = Number(process.env.NYX_SOAK_INTERVAL_MS || 30_000)
const reportPath = process.env.NYX_SOAK_REPORT || path.join(here, '..', 'soak-report.json')
const maxGrowth = Number(process.env.NYX_SOAK_MAX_GROWTH || 1.25)
const maxConsecutiveFailures = Number(process.env.NYX_SOAK_MAX_FAILURES || 3)
// The release gate is six hours. Shorter runs are diagnostics and may not have
// visited every route yet; only the gate run is failed for missing coverage.
const releaseGateMinutes = 360
// Mirror the Electron process output so a backend crash is visible in the soak
// log even when the renderer dies first.
process.env.NYX_E2E_DEBUG ||= '1'
const routes = routeSmoke
// Every user-facing component has an API behind the screen. Probe the cheap,
// read-only status endpoints so a broken module fails the soak even when its
// page still renders a cached or empty state.
const componentProbes = [
  ['version', '/api/version'],
  ['proxy capture', '/api/proxy/capture'],
  ['mitm', '/api/mitm/status'],
  ['network', '/api/network/status'],
  ['sensors', '/api/sensors'],
  ['interceptor', '/api/interceptor/status'],
  ['active scanner queue', '/api/active-scanner/queue/active'],
]
const expectedComponents = ['health', ...componentProbes.map(([name]) => name)]

if (!Number.isFinite(minutes) || minutes <= 0) {
  console.error('NYX_SOAK_MINUTES must be a positive number')
  process.exit(2)
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms))

// Playwright page.evaluate() and Electron's getAppMetrics() do not always
// honour a timeout when the renderer/main process is wedged. Without this
// watchdog a soak can sit on one route for hours and never report why.
function withTimeout(promise, ms, label) {
  let timer
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms)
  })
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer))
}
const target = await startTarget(await freePort(8099))
const app = await launchApp()
const started = Date.now()
const samples = []
const failures = []
const routesSeen = new Set()
const componentsSeen = new Set()
// A fatal error stops the route loop instead of hammering a dead window for
// hours. The partial report is still written below.
let fatal = null
let consecutiveFailures = 0

function elapsed() {
  return Math.round((Date.now() - started) / 1000)
}

function coverage() {
  const missingRoutes = routes.map(([route]) => route).filter((route) => !routesSeen.has(route))
  const missingComponents = expectedComponents.filter((name) => !componentsSeen.has(name))
  return {
    release_gate_minutes: releaseGateMinutes,
    full_coverage_run: minutes >= releaseGateMinutes,
    expected_routes: routes.length,
    covered_routes: [...routesSeen].sort(),
    missing_routes: missingRoutes,
    expected_components: expectedComponents,
    covered_components: expectedComponents.filter((name) => componentsSeen.has(name)),
    missing_components: missingComponents,
  }
}

async function backendLogTail(maxChars = 6000) {
  try {
    const text = await fs.readFile(app.backendLog, 'utf8')
    return text.slice(-maxChars)
  } catch {
    return ''
  }
}

async function writeReport(partial) {
  const report = {
    minutes,
    started_at: new Date(started).toISOString(),
    finished_at: new Date().toISOString(),
    max_rss_growth: maxGrowth,
    partial,
    fatal,
    samples,
    failures,
    coverage: coverage(),
    backend_log: app.backendLog,
    backend_tail: await backendLogTail(),
    passed: !fatal && failures.length === 0 && samples.length > 0,
  }
  await fs.mkdir(path.dirname(reportPath), { recursive: true })
  await fs.writeFile(reportPath, JSON.stringify(report, null, 2))
  return report
}

try {
  console.log(`[soak] start: ${minutes} min, route every ${Math.round(intervalMs / 1000)}s, ${routes.length} routes`)
  await gotoRoute(app, '/dashboard')
  routesSeen.add('/dashboard')
  let index = 0

  while (Date.now() - started < minutes * 60_000) {
    const [route, expected] = routes[index % routes.length]
    index += 1
    try {
      await withTimeout(gotoRoute(app, route), 30_000, `${route} navigation`)
      await withTimeout(
        app.page.getByText(expected, { exact: false }).first().waitFor({ timeout: 20_000 }),
        25_000,
        `${route} content`,
      )
      const body = await withTimeout(app.page.locator('body').innerText(), 15_000, `${route} body`)
      if (body.includes('Something went wrong')) failures.push(`${route}: error boundary`)
      routesSeen.add(route)

      const health = await withTimeout(app.api('GET', '/health'), 65_000, `${route} health`)
      if (health.status === 'ok') componentsSeen.add('health')
      const probes = await Promise.all(componentProbes.map(async ([name, endpoint]) => {
        const data = await withTimeout(app.api('GET', endpoint), 65_000, `${route} ${name}`)
        componentsSeen.add(name)
        return [name, data]
      }))
      const metrics = await withTimeout(
        app.app.evaluate(({ app: electronApp }) =>
          electronApp.getAppMetrics().reduce(
            (total, metric) => ({
              workingSet: total.workingSet + (metric.memory?.workingSetSize || 0),
              cpu: total.cpu + (metric.cpu?.percentCPUUsage || 0),
            }),
            { workingSet: 0, cpu: 0 },
          ),
        ),
        15_000,
        `${route} metrics`,
      )
      const sample = {
        at: new Date().toISOString(),
        elapsed_s: elapsed(),
        route,
        status: health.status,
        uptime_s: health.uptime_sec,
        memory: health.memory,
        cpu_percent: health.cpu_percent ?? null,
        electron_working_set_kb: metrics.workingSet,
        electron_cpu_percent: Math.round(metrics.cpu * 10) / 10,
        capture_active: probes.find(([name]) => name === 'proxy capture')?.[1]?.capture_active ?? null,
        components: probes.map(([name]) => name),
      }
      samples.push(sample)
      consecutiveFailures = 0
      console.log(
        `[soak] ${sample.elapsed_s}s ${route} status=${sample.status} ` +
        `mem=${JSON.stringify(sample.memory)} cpu=${sample.cpu_percent}% ` +
        `electron=${sample.electron_working_set_kb}KB/${sample.electron_cpu_percent}% ` +
        `coverage=${routesSeen.size}/${routes.length} routes, ${componentsSeen.size}/${expectedComponents.length} components`,
      )
      if (health.status !== 'ok') failures.push(`${route}: health ${health.status}`)
    } catch (error) {
      failures.push(`${route}: ${error.message}`)
      consecutiveFailures += 1
      console.error(`[soak] FAIL ${route}: ${error.message}`)
      if (/Target page, context or browser has been closed|has been closed|Browser closed/i.test(error.message)) {
        fatal = `browser closed during ${route}: ${error.message}`
      } else if (consecutiveFailures >= maxConsecutiveFailures) {
        fatal = `${consecutiveFailures} consecutive failures; last: ${error.message}`
      }
    }

    // Write every sample so a kill, a crash or the 6h timeout never loses the
    // whole run. The final write below replaces this partial copy.
    await writeReport(true).catch(() => {})
    if (fatal) {
      console.error(`[soak] FATAL ${fatal}`)
      break
    }

    const remaining = minutes * 60_000 - (Date.now() - started)
    if (remaining > 0) await sleep(Math.min(intervalMs, remaining))
  }

  if (samples.length === 0) failures.push('no health samples were collected')
  // The release gate compares the last sample with the hour-1 baseline, not
  // with process startup (where caches and native libs are still warming).
  // The growth gate needs an hour-1 baseline. A short diagnostic run would
  // otherwise compare post-startup warmup with the first sample and report a
  // leak that is not one, so the gate only applies to runs of at least an hour.
  const baselineSample = samples.find((sample) => sample.elapsed_s >= 3600) || samples[0]
  const baseline = baselineSample?.memory?.rss_mb
  const last = samples[samples.length - 1]?.memory?.rss_mb
  if (minutes >= 60 && typeof baseline === 'number' && typeof last === 'number' && baseline > 0) {
    const growth = last / baseline
    if (growth > maxGrowth) {
      failures.push(`RSS grew ${growth.toFixed(2)}x from hour 1 (limit ${maxGrowth}x)`)
    }
  }

  // A six-hour gate that skipped screens is not a full-component gate.
  if (minutes >= releaseGateMinutes) {
    for (const route of coverage().missing_routes) failures.push(`route never visited: ${route}`)
    for (const name of coverage().missing_components) failures.push(`component never probed: ${name}`)
  }

  const report = await writeReport(false)
  console.log(`[soak] report: ${reportPath}`)
  if (!report.passed) {
    console.error(`[soak] FAIL ${failures.length} check(s)${fatal ? ` — fatal: ${fatal}` : ''}`)
    process.exitCode = 1
  } else {
    console.log(`[soak] PASS ${samples.length} samples, ${routesSeen.size}/${routes.length} routes, ${componentsSeen.size}/${expectedComponents.length} components`)
  }
} catch (error) {
  fatal = fatal || error.message
  await writeReport(true).catch(() => {})
  throw error
} finally {
  await withTimeout(app.close(), 30_000, 'app close').catch(() => {})
  await target.stop().catch(() => {})
}
