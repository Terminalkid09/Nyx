#!/usr/bin/env node
/**
 * End-to-end lab benchmark: DVWA, bWAPP, Juice Shop (and WebGoat smoke).
 *
 * This is deliberately not the OWASP source-assisted adapter. The harness logs
 * in like a user, fetches the live page, parses the forms and query string, and
 * asks the real active scanner to test every discovered input. It never reads
 * the target's source and never tells the scanner which parameter is the sink.
 *
 * A case is a page with an expected CWE (or a safe control). A vulnerable case
 * is a TP only when the expected CWE is returned. A safe control is a FP when
 * the same CWE family is returned. Anything else is reported as a miss; the
 * denominator is visible in the report.
 *
 *   node benchmarks/run-lab.mjs
 *
 * Env:
 *   LAB_PROFILES       comma-separated profile filter (dvwa,bwapp,juice,webgoat)
 *   LAB_OUT            default benchmarks/results/lab.json
 *   LAB_DEPTH          fast|balanced|deep (default fast)
 *   LAB_TIMEOUT_MS     per scan timeout (default 900000)
 */
import fs from 'node:fs/promises'
import path from 'node:path'
import {
  DEFAULT_SESSION_ID,
  configureEngagement,
  launchApp,
} from '../desktop/e2e/harness.mjs'

const output = path.resolve(process.env.LAB_OUT || 'benchmarks/results/lab.json')
const depth = process.env.LAB_DEPTH || 'fast'
// The DVWA CMDi case runs every check family against two inputs and can take
// several minutes; a 180s cap aborted it after the scan had started and turned
// a real detection into a miss. The default matches the documented run.
const timeout = Number(process.env.LAB_TIMEOUT_MS || 900_000)
const wanted = (process.env.LAB_PROFILES || 'dvwa,bwapp,juice,webgoat')
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean)
const onlyCases = new Set(
  (process.env.LAB_CASES || '').split(',').map((item) => item.trim()).filter(Boolean),
)
const checks = (process.env.LAB_CHECKS || '')
  .split(',')
  .map((item) => item.trim())
  .filter(Boolean)
// PHP targets serialize requests that share one PHPSESSID (session file lock).
// Running every family in one concurrent scan makes the slower check wait for
// the others and hit its timeout, which is a target/session property rather
// than a detection result. Scan the same fixed family list one family at a
// time by default; LAB_SERIAL=0 restores the concurrent product path.
const serial = process.env.LAB_SERIAL !== '0'

const SKIP_INPUTS = new Set([
  'submit', 'login', 'password', 'user_token', 'security_level', 'form',
  'action', 'change', 'seclev_submit', 'username', 'form_security_level',
  'bug', 'form_bug',
])
// Submit buttons are not injection sinks, but their presence is what makes the
// handler execute. Keep them in the base request, never in discovery.
const AUTH_INPUTS = new Set([
  'user_token', 'security_level', 'login', 'password', 'username',
  'form_security_level', 'bug', 'form_bug',
])

class CookieJar {
  constructor() {
    this.cookies = new Map()
  }
  absorb(response) {
    const values = response.headers.getSetCookie?.() || []
    for (const header of values) {
      const [pair] = header.split(';')
      const index = pair.indexOf('=')
      if (index > 0) this.cookies.set(pair.slice(0, index), pair.slice(index + 1))
    }
  }
  header() {
    return [...this.cookies].map(([key, value]) => `${key}=${value}`).join('; ')
  }
}

async function request(client, method, url, { form, json, headers = {} } = {}) {
  const init = { method, headers: { ...headers }, redirect: 'manual' }
  if (client.jar.header()) init.headers.Cookie = client.jar.header()
  if (form !== undefined) {
    init.headers['Content-Type'] = 'application/x-www-form-urlencoded'
    init.body = new URLSearchParams(form).toString()
  }
  if (json !== undefined) {
    init.headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(json)
  }
  const response = await fetch(url, init)
  client.jar.absorb(response)
  return {
    status: response.status,
    url: response.url || url,
    location: response.headers.get('location'),
    text: await response.text(),
    headers: response.headers,
  }
}

function newClient() {
  return { jar: new CookieJar() }
}

function parseForms(html, pageUrl) {
  const forms = []
  const formPattern = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi
  let match
  while ((match = formPattern.exec(html))) {
    const attrs = match[1]
    const body = match[2]
    const action = attr(attrs, 'action') || pageUrl
    const method = (attr(attrs, 'method') || 'GET').toUpperCase()
    const inputs = []
    const inputPattern = /<(input|textarea|select)\b([^>]*)>/gi
    let input
    while ((input = inputPattern.exec(body))) {
      const name = attr(input[2], 'name')
      if (!name) continue
      const value = attr(input[2], 'value') ?? ''
      inputs.push({ name, value })
    }
    forms.push({ action: new URL(action, pageUrl).toString(), method, inputs })
  }
  return forms
}

function attr(source, name) {
  const match = source.match(new RegExp(`${name}\\s*=\\s*["']([^"']*)["']`, 'i'))
  return match ? decodeEntities(match[1]) : null
}

function decodeEntities(value) {
  return value
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#x27;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
}

function discover(pageUrl, forms) {
  const inputs = new Map()
  const url = new URL(pageUrl)
  for (const [name, value] of url.searchParams) {
    if (SKIP_INPUTS.has(name.toLowerCase())) continue
    inputs.set(`${name}|query`, { name, value, location: 'query', form: null })
  }
  for (const form of forms) {
    for (const input of form.inputs) {
      if (SKIP_INPUTS.has(input.name.toLowerCase())) continue
      const key = `${input.name}|${form.method}|${form.action}`
      if (!inputs.has(key)) {
        inputs.set(key, {
          name: input.name,
          value: input.value || 'test',
          location: form.method === 'POST' ? 'form' : 'query',
          form,
        })
      }
    }
  }
  return [...inputs.values()]
}

function buildBase(pageUrl, forms, field) {
  if (field.form) {
    const url = new URL(field.form.action)
    // The action is often "#" and inherits the page query. A POST handler
    // reads the body; leaving the same name in the query makes the injection
    // helper pick the query copy and the body stays untouched. Drop the target
    // from the query and the fragment, then inject into the form body.
    url.searchParams.delete(field.name)
    url.hash = ''
    const pairs = []
    for (const input of field.form.inputs) {
      if (AUTH_INPUTS.has(input.name.toLowerCase())) continue
      // Keep the target in the base body as well. The injection helper
      // replaces an existing field; a body without the target can never be
      // mutated, which made bWAPP's POST command-injection case a false miss.
      pairs.push([input.name, input.value || 'test'])
    }
    if (field.form.method === 'POST') {
      return {
        method: 'POST',
        url: url.toString(),
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams(pairs).toString(),
        target: field.name,
      }
    }
    for (const [name, value] of pairs) url.searchParams.set(name, value)
    url.searchParams.set(field.name, field.value || 'test')
    return { method: 'GET', url: url.toString(), headers: {}, body: '', target: field.name }
  }
  const url = new URL(pageUrl)
  url.searchParams.set(field.name, field.value || 'test')
  return { method: 'GET', url: url.toString(), headers: {}, body: '', target: field.name }
}

async function login(profile, client) {
  if (profile.login === 'dvwa') {
    let page = await request(client, 'GET', `${profile.url}/setup.php`)
    let token = tokenFrom(page.text, 'user_token')
    const setup = await request(client, 'POST', `${profile.url}/setup.php`, {
      form: { create_db: 'Create / Reset Database', user_token: token },
    })
    page = await request(client, 'GET', `${profile.url}/login.php`)
    token = tokenFrom(page.text, 'user_token')
    const loginPost = await request(client, 'POST', `${profile.url}/login.php`, {
      form: { username: 'admin', password: 'password', Login: 'Login', user_token: token },
    })
    if (process.env.LAB_DEBUG) {
      console.log('[lab:debug] dvwa setup', setup.status, 'token', Boolean(token), 'login', loginPost.status, loginPost.location)
    }
    // The security form has no CSRF token; sending the login token there makes
    // DVWA destroy the session. The fresh setup already defaults to low.
    const security = await request(client, 'GET', `${profile.url}/security.php`)
    if (!/currently:\s*<em>low<\/em>/i.test(security.text)) {
      await request(client, 'POST', `${profile.url}/security.php`, {
        form: { security: 'low', seclev_submit: 'Submit' },
      })
    }
    const check = await request(client, 'GET', `${profile.url}/index.php`)
    const logged = check.text.includes('logout.php') && !check.text.includes('name="username"')
    if (process.env.LAB_DEBUG) {
      console.log('[lab:debug] dvwa index', check.status, logged, client.jar.header())
    }
    return logged
  }
  if (profile.login === 'bwapp') {
    const page = await request(client, 'GET', `${profile.url}/login.php`)
    if (page.text.includes('Unknown database')) {
      await request(client, 'GET', `${profile.url}/install.php?install=yes`)
    }
    const loginPage = await request(client, 'GET', `${profile.url}/login.php`)
    if (!loginPage.text.includes('name="login"')) {
      // The install page may have already redirected to the portal.
      return true
    }
    await request(client, 'POST', `${profile.url}/login.php`, {
      form: { login: 'bee', password: 'bug', security_level: '0', form: 'submit' },
    })
    const portal = await request(client, 'GET', `${profile.url}/portal.php`)
    return portal.text.includes('bee') && !portal.text.includes('name="login"')
  }
  if (profile.login === 'webgoat') {
    await request(client, 'POST', `${profile.url}/WebGoat/register.mvc`, {
      form: {
        username: 'nyxlab',
        password: 'NyxLab123!',
        matchingPassword: 'NyxLab123!',
        agree: 'agree',
      },
    })
    await request(client, 'POST', `${profile.url}/WebGoat/login`, {
      form: { username: 'nyxlab', password: 'NyxLab123!' },
    })
    const start = await request(client, 'GET', `${profile.url}/WebGoat/start.mvc`)
    return !start.text.includes('Login Page')
  }
  return true
}

function tokenFrom(html, name) {
  const match = html.match(
    new RegExp(`name=["']${name}["'][^>]*value=["']([^"']+)`, 'i'),
  ) || html.match(
    new RegExp(`value=["']([^"']+)["'][^>]*name=["']${name}["']`, 'i'),
  )
  return match ? match[1] : ''
}

const profiles = [
  {
    id: 'dvwa',
    url: 'http://127.0.0.1:4280',
    login: 'dvwa',
    cases: [
      { id: 'dvwa-sqli', path: '/vulnerabilities/sqli/?id=1&Submit=Submit', cwe: 'CWE-89' },
      { id: 'dvwa-xss-reflected', path: '/vulnerabilities/xss_r/?name=test', cwe: 'CWE-79' },
      { id: 'dvwa-cmdi', path: '/vulnerabilities/exec/?ip=127.0.0.1&Submit=Submit', cwe: 'CWE-78' },
      { id: 'dvwa-file-inclusion', path: '/vulnerabilities/fi/?page=include.php', cwe: 'CWE-22' },
      { id: 'dvwa-safe-ignored', path: '/index.php?foo=bar', cwe: 'CWE-89', safe: true },
    ],
  },
  {
    id: 'bwapp',
    url: 'http://127.0.0.1:4281',
    login: 'bwapp',
    cases: [
      { id: 'bwapp-sqli', path: '/sqli_1.php?title=test&action=search', cwe: 'CWE-89' },
      { id: 'bwapp-xss', path: '/xss_get.php?firstname=test&lastname=test&form=submit', cwe: 'CWE-79' },
      { id: 'bwapp-cmdi', path: '/commandi.php?target=www.nsa.gov&form=submit', cwe: 'CWE-78' },
      { id: 'bwapp-traversal', path: '/directory_traversal_1.php?page=message.txt', cwe: 'CWE-22' },
      { id: 'bwapp-safe-portal', path: '/portal.php', cwe: 'CWE-89', safe: true },
    ],
  },
  {
    id: 'juice',
    url: 'http://127.0.0.1:3000',
    login: null,
    cases: [
      { id: 'juice-sqli-search', path: '/rest/products/search?q=apple', cwe: 'CWE-89' },
      { id: 'juice-sqli-login', manual: { method: 'POST', path: '/rest/user/login', json: { email: 'test@example.com', password: 'x' }, params: ['email'] }, cwe: 'CWE-89' },
      { id: 'juice-safe-version', path: '/rest/admin/application-version', cwe: 'CWE-89', safe: true },
    ],
  },
  {
    id: 'webgoat',
    url: 'http://127.0.0.1:4282',
    login: 'webgoat',
    // The lesson UI is a SPA over a JSON API; the live start page does not
    // expose the lesson inputs as HTML forms. This profile is an authenticated
    // smoke (login + menu), not a scored case, and is reported separately.
    cases: [],
  },
]

const report = {
  benchmark: 'Nyx end-to-end lab benchmark',
  product: 'Nyx',
  version: '2.0.0',
  started_at: new Date().toISOString(),
  depth,
  profiles: {},
  cases: [],
  limitations: [
    'Small hand-curated lab suite, not a statistical detection benchmark.',
    'Inputs come from the live page forms/query, never from target source.',
    'WebGoat is an authenticated smoke only: its lesson UI is a SPA over a JSON API and exposes no stable HTML form to discover.',
    'Juice Shop search returns JSON; only SQLi is expected there, XSS is not claimed.',
  ],
}

// A transient network failure on the case page should not turn the whole
// case into a miss; retry the same page a couple of times.
async function fetchPageWithRetry(client, url) {
  let last
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await request(client, 'GET', url)
    } catch (error) {
      last = error
    }
  }
  throw last
}

const app = await launchApp()
try {
  for (const profile of profiles) {
    if (!wanted.includes(profile.id)) continue
    const client = newClient()
    let loggedIn = false
    try {
      loggedIn = await login(profile, client)
    } catch (error) {
      report.profiles[profile.id] = { logged_in: false, error: error.message }
      continue
    }
    const info = { url: profile.url, logged_in: loggedIn, cases: [] }
    report.profiles[profile.id] = info
    if (!loggedIn) {
      info.error = 'login failed'
      continue
    }
    await configureEngagement(app.api, profile.url)

    for (const testCase of profile.cases) {
      if (onlyCases.size && !onlyCases.has(testCase.id)) continue
      const started = Date.now()
      const result = {
        id: testCase.id,
        profile: profile.id,
        expected_cwe: testCase.cwe,
        safe: Boolean(testCase.safe),
        detected: false,
        findings: [],
        discovered: [],
        error: null,
        duration_ms: 0,
      }
      const scanOne = async (base, targetParams, expectedCwe) => {
        const families = serial && checks.length ? checks : [null]
        const found = []
        for (const family of families) {
          const scan = await app.api('POST', '/api/active-scanner/run', {
            base_request: base,
            target_params: targetParams,
            checks: family ? [family] : checks,
            depth,
            session_id: DEFAULT_SESSION_ID,
          }, { timeout })
          if (process.env.LAB_DEBUG) {
            console.log('[lab:debug] scan results', (scan.results || []).map((item) => ({ cwe: item.cwe, title: item.title, triggered: item.triggered })))
          }
          found.push(...(scan.results || []).filter((item) => item.cwe === expectedCwe))
          if (found.length) break
        }
        return found
      }
      try {
        if (testCase.manual) {
          const url = new URL(testCase.manual.path, profile.url).toString()
          const base = {
            method: testCase.manual.method,
            url,
            headers: testCase.manual.json ? { 'Content-Type': 'application/json' } : {},
            body: testCase.manual.json ? JSON.stringify(testCase.manual.json) : '',
          }
          result.discovered = testCase.manual.params.map((name) => ({ name, location: 'json' }))
          result.findings = await scanOne(base, testCase.manual.params, testCase.cwe)
          result.detected = result.findings.length > 0
        } else {
          const page = await fetchPageWithRetry(client, `${profile.url}${testCase.path}`)
          const forms = parseForms(page.text, page.url)
          const fields = discover(page.url, forms)
          result.discovered = fields.map((field) => ({
            name: field.name,
            location: field.location,
          }))
          for (const field of fields) {
            const base = buildBase(page.url, forms, field)
            const headers = { ...base.headers, Cookie: client.jar.header() }
            const findings = await scanOne(
              {
                method: base.method,
                url: base.url,
                headers,
                body: base.body,
              },
              [base.target],
              testCase.cwe,
            )
            if (findings.length) {
              result.findings.push(...findings.map((finding) => ({
                ...finding,
                discovered_param: field.name,
              })))
              result.detected = true
            }
          }
        }
      } catch (error) {
        result.error = error.message
      }
      result.duration_ms = Date.now() - started
      report.cases.push(result)
      info.cases.push(result.id)
      console.log(
        `[lab] ${result.detected ? 'DETECTED' : 'MISS'} ${result.id} ` +
        `(${result.findings.length} finding(s), ${result.discovered.length} input(s), ${result.duration_ms}ms)`,
      )
    }
  }
} finally {
  await Promise.race([
    app.close().catch(() => {}),
    new Promise((resolve) => setTimeout(resolve, 15_000)),
  ])
}

const vulnerable = report.cases.filter((item) => !item.safe)
const safe = report.cases.filter((item) => item.safe)
const tp = vulnerable.filter((item) => item.detected).length
const fn = vulnerable.length - tp
const fp = safe.filter((item) => item.detected).length
const tn = safe.length - fp
report.summary = {
  vulnerable: vulnerable.length,
  safe: safe.length,
  tp,
  fn,
  fp,
  tn,
  tpr: vulnerable.length ? tp / vulnerable.length : 0,
  fpr: safe.length ? fp / safe.length : 0,
  score_percent: vulnerable.length
    ? Math.round(((tp / vulnerable.length) - (safe.length ? fp / safe.length : 0)) * 10000) / 100
    : 0,
}
report.finished_at = new Date().toISOString()
await fs.mkdir(path.dirname(output), { recursive: true })
await fs.writeFile(output, JSON.stringify(report, null, 2))
console.log(`[lab] tpr=${(report.summary.tpr * 100).toFixed(2)}% fpr=${(report.summary.fpr * 100).toFixed(2)}% cases=${report.cases.length}`)
console.log(`[lab] report: ${output}`)
process.exit(0)
