# Nyx benchmark summary

This is the short, decision-oriented summary. The exact commands, raw
methodology and per-category notes live in
[`../benchmarks/README.md`](../benchmarks/README.md). Raw reports are written to
`benchmarks/results/` and are intentionally not committed.

**Snapshot:** 13 December 2026 · Nyx 2.0.0 · branch
`feat/production-readiness` (PR #14) · Windows 11 · Python 3.15 · Electron 43.

## 1. At a glance

| Suite | Cases | TP | FN | FP | TN | TPR | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| OWASP Benchmark 1.2 | 2,740 | 1,267 | 148 | 0 | 1,325 | **89.54%** | **0.00%** |
| Lab (DVWA, bWAPP, Juice Shop) | 13 | 10 | 0 | 0 | 3 | **100%** | **0.00%** |
| Feature E2E (synthetic local target) | 28 checks | 28 pass | 0 | — | — | **100% pass** | — |

The OWASP number is the only statistical detection claim. The lab suite is a
small real-target check, and the feature E2E is a functional regression suite:
it proves that a feature works end to end, not that Nyx detects every
vulnerability class. The format/exploit lab adds **58/58** passing checks on
13 December 2026; an authorized passive scan of 14 real URLs found no confirmed
injection (section 5).

## 2. OWASP Benchmark

- Target: OWASP Benchmark 1.2, local Tomcat/HSQLDB, all **2,740** cases
  (**1,415 vulnerable / 1,325 safe**).
- Run: eleven category groups, each with a fresh Electron/Nyx process, merged
  by case name. Total wall time **64.2 minutes**, concurrency 8.
- Confusion matrix: **TP 1,267, FN 148, FP 0, TN 1,325**.
- **TPR 89.54%, FPR 0.00%, score 89.54%.**
- This is a **hybrid** score: hash and cryptography are source-assisted because
  the benchmark writes the digest/ciphertext to a file it never serves. The
  other nine categories are DAST. It is not pure DAST and not evidence of
  parity with a commercial scanner.

| Category | TP / vulnerable | TPR | FP | Mode |
|---|---:|---:|---:|---|
| Hash | 129 / 129 | 100.00% | 0 | source-assisted |
| Cryptography | 130 / 130 | 100.00% | 0 | source-assisted |
| Weak randomness | 218 / 218 | 100.00% | 0 | DAST |
| Trust boundary | 83 / 83 | 100.00% | 0 | DAST |
| Secure cookie | 36 / 36 | 100.00% | 0 | DAST |
| XSS | 246 / 246 | 100.00% | 0 | DAST |
| LDAP injection | 27 / 27 | 100.00% | 0 | DAST |
| XPath injection | 15 / 15 | 100.00% | 0 | DAST |
| Path traversal | 107 / 133 | 80.45% | 0 | DAST |
| SQL injection | 212 / 272 | 77.94% | 0 | DAST |
| Command injection | 64 / 126 | 50.79% | 0 | DAST |

### Why the 148 false negatives exist

These are **unobservable sinks**, not hidden failures or findings added to game
the matrix:

- **60 SQLi**: write-only `batchUpdate`, stored procedures, or
  parameter-name/enumeration guards that return no query result.
- **62 command injection**: the input is passed as an environment array, so
  command output never reaches the HTTP response.
- **26 path traversal**: the case writes a file and echoes nothing, or resolves
  a path that does not exist on the host.

The path-traversal payload list names no benchmark file: short writable paths
use random names, so a case that only proves a write through the benchmark's
own test file stays missed. Eight of eleven categories are at or above 85%;
path traversal, SQLi and CMDi are below it because the ground truth itself is
not observable over HTTP, not because the checks were tuned to the benchmark.

## 3. Lab suite

Real, deliberately vulnerable applications, scanned through the live UI/form
discovery path (not the OWASP adapter):

| Target | Scored vulnerable | TP | FN | Safe controls | FP |
|---|---:|---:|---:|---:|---:|
| DVWA 1.10 | 4 | 4 | 0 | 1 | 0 |
| bWAPP 2.2 | 4 | 4 | 0 | 1 | 0 |
| OWASP Juice Shop | 2 | 2 | 0 | 1 | 0 |
| **Total** | **10** | **10** | **0** | **3** | **0** |

WebGoat is an authenticated smoke only (login + lesson menu), not a scored
target. The sample is intentionally small: it checks that the scanner reaches
real apps with real sessions and forms, not a detection percentage.

### Format, exploit and hand-off lab (Docker)

`benchmarks/lab/` is a deliberately vulnerable Python stdlib app that exists
only for this test. It listens on `127.0.0.1:18099`, and the compose network
`nyx-format-lab` is private. It is not a public target and it is not part of the
product.

The lab matrix drives CMDi, SQLi and path traversal through the same
`RequestContext`/`inject_param` layer used by the real checks, across query,
form, JSON, XML, multipart, GraphQL variables, cookie, header and path
locations. It also runs 18 specialized checks and produces signed CMDi/SQLi
PoCs and interactive hand-offs for every terminal mode. Last local run:
**58 passed in 25.86 s**.

The terminal hand-off test is deliberately separate from generation:

1. `build_terminal_handoff()` creates a signed interactive bash script;
2. no HTTP request is sent during generation;
3. the script is written as a file and run in `nyx-lab-runner` on
   `nyx-format-lab`, with the operator's `id`, `pwd`, `recon`, `cd files`,
   `ls` and `exit` typed into the REPL;
4. the target returns `uid=0(root)`, `/app`, `readme.txt` after `cd files`, and
   the container's `uname -a` **inside the disposable container**.

The same generator selects a command prompt for CMDi and a raw-payload prompt
for SQLi, file/LFI, SSRF, template, XML, LDAP, XPath and NoSQL findings. The
script opens the operating system's terminal; it does not build a terminal UI
inside Nyx. A line is sent only after the operator presses Enter. The command
console keeps a `cd` chain and prepends it to each stateless request, and the
lab runs one raw-payload hand-off for SQLi, file/LFI, SSRF, SSTI, XXE, LDAP,
XPath, NoSQL and the generic payload mode.

The `root` identity is the container's, not the host's. The test proves that
the script is runnable, that the target resolves only on the lab network, and
that the helper is not auto-executed by Nyx. CI job **Format lab (Docker)** runs
the same 58 checks on Ubuntu; a local Docker daemon is required for the command
in section 7.

## 4. Feature E2E

`cd desktop && npm run e2e` launches the real Electron shell, the real backend,
the real proxy and a synthetic local target. CI reaches **28/28** when
testfire.net is reachable. The 14 December 2026 local run was **27 passed, 1
skipped, 0 failed** because the host could not reach the external target.

| Area | What the run proved | Measured result |
|---|---|---|
| Packaged version / executor | UI and API agree on 2.0.0; HTTP/2 and browser source advertised | v2.0.0 |
| Window token and RoE | per-window token, signed engagement, scope/RoE fail closed | children=1 |
| Routes | every sidebar route renders | 41 routes |
| Docked browser | traffic goes through the proxy and is tagged `source=browser` | HTTP 200 |
| WebSocket | text and binary frames captured; pause/edit/forward works | edited frame delivered |
| Repeater / History | a real request is sent and the response rendered; History hands to Verifier | OK |
| Active scanner | SQLi and reflected XSS confirmed by real probes | sqli=1, xss=1 |
| Crawler | live links and forms discovered | **7 URLs, 3 forms** |
| Site Map | captured tree plus a real `content_discovery.txt` run | **3 paths from 79 requests** |
| Attack Path | stored findings rendered as a bounded graph | **95 connected nodes of 98, 151 edges** |
| Intruder | wordlist attack actually sent every payload | **45/45 requests** |
| Recommendations | card explains itself and prefills the target tool | `generate_exploit` |
| Reporter | JSON report generated from stored findings | **98 stored findings** |
| Terminal hand-off | interactive system-terminal console; lines sent only when typed | PowerShell |
| Verifier / Auto Exploit | baseline delta confirmed; real GET probes executed | 8 probes |
| A/B Test | IDOR flagged across two identities + anonymous | OK |
| OpenAPI import | endpoint inventory produced with warnings | OK |
| Match & Replace / Interceptor | form traffic rewritten; paused request edited and forwarded | trace persisted |
| QUIC | drop mode is default and HTTP/3 is not decrypted | OK |
| External target | real network request reached testfire.net | HTTP 200 |
| RoE deactivation | takes effect live without restarting the tool | OK |

The external testfire.net row depends on network reachability. The 14 December
2026 local gate skipped it because the host could not reach the internet; it is
not evidence that the external check failed.

The **98 stored findings** are not 98 distinct vulnerabilities: the synthetic
target intentionally returns many passive/active findings in one session. The
number proves that the reporter reads the stored session, not a detection rate.

### Visual check

The E2E writes the screenshots under `desktop/e2e/artifacts/` and they are
intentionally **not committed**: they are generated artifacts, not source.
The last run produced `07-sitemap.png`, `08-sitemap-discovery.png` and
`09-attack-path.png` against the synthetic local target. The Site Map discovery
run found `login`, `.env` and `robots.txt`; the Attack Path screen shows 95 of
the 98 stored findings (the 3 isolated findings are hidden by Connected
only) and 151 connections; the E2E also clicks Show all and confirms the view
returns to 98 nodes. An edge is a correlation from stored evidence, not
proof that the chain was exploited.

## 5. Passive scan of a real site (authorized)

On 13 December 2026 the owner authorized a passive-only scan of
`https://www.photosamo.com/`. Nyx sent GET requests only, same origin, maximum
300 URLs, 2 requests/second. Forms, login/admin paths, discovery, feeds,
trackback and query strings were excluded. No exploit, form submission or
authenticated request was sent.

**Result:** 14 URLs requested, 14 successful, 2,954 checks, 0 check errors,
12.2 seconds. The raw report has **14 findings: 0 critical, 2 high, 3 medium,
4 low, 5 info**. Grouping the duplicate header checks gives the real picture:

| Finding | URLs | Assessment |
|---|---:|---|
| Content-Security-Policy missing | 14 | real hardening gap |
| Strict-Transport-Security missing | 14 | real hardening gap |
| X-Frame-Options / frame-ancestors missing | 14 | real clickjacking hardening gap |
| X-Content-Type-Options missing | 14 | real hardening gap |
| Referrer-Policy missing | 14 | real hardening gap |
| `Server: aruba-proxy` | 14 | low-confidence fingerprint, expected on shared hosting |
| Cache-busting static asset URLs | 6 | informational, normal WordPress behavior |

No SQL injection, XSS, command injection, path traversal, GraphQL issue or
open redirect was confirmed. The first run produced 21 findings, including
seven high-severity HTML false positives and same-origin redirects reported as
open redirects; those checks were corrected (section 7 and the changelog), not
hidden in the report.

The technology fingerprint is version-aware: **WordPress 7.2**, **All in One
SEO (AIOSEO) 5.0.4**, jQuery 3.7.1, jQuery Migrate 3.6.0, theme Extendable, and
plugin slugs `complianz-gdpr`, `portfolio-wp`, `wp-content-copy-protector` and
`wpforms-lite` (the last one only on pages that load it). Version-based
advisory, not an exploit result:

- AIOSEO 5.0.4 is the fixed release for **CVE-2026-109367** (unauthenticated
  sensitive information disclosure through the `s` search parameter, affecting
  <= 5.0.3), so that issue is not applicable to this version.
- 5.0.4 is still inside the published range of **CVE-2026-128038**
  (authenticated subscriber-level stored XSS, affecting <= 5.0.5) and
  **WPSEC-2026-4010** (CSRF to SEO title/meta overwrite, affecting <= 5.0.5.1).
  Neither was exploited here: the scan was unauthenticated and active tests
  were out of scope. Update AIOSEO to the latest release (at least 5.0.6.1)
  after a staging check.

Limits: this is a 14-URL passive sample, not a full WordPress audit. The site
canonicalizes most routes and the scan deliberately excludes query strings, so
it cannot exercise the `s=` search path used by the AIOSEO advisory. It does not
test authenticated areas, plugin endpoints or the server. Do not quote it as
proof that the site is exploitable, or as proof that it is clean outside the
sample.

## 6. Resource footprint

Measured with `NYX_SOAK_MINUTES=2 npm run soak` on Windows 11, source Electron
shell + source backend, cycling `/dashboard`, `/workbench`, `/scanner` and
`/network`. Four samples, no failures, no crash.

| Process | Idle working set / RSS | Notes |
|---|---:|---|
| Electron shell (all processes) | **498–528 MiB** | hardware acceleration disabled |
| Python backend | **172–190 MiB** | FastAPI, mitmproxy, SQLite, scanner, embedded OAST |
| **Total** | **≈670–702 MiB** | two long-lived processes |

Before disabling hardware acceleration, the Electron total was **550–588 MiB**
and the combined total **≈722–778 MiB**. Disabling the GPU removed roughly
**25–60 MiB** and one crash-prone process without changing the functional E2E.

Idle CPU in the same short window: backend **0.0%**, Electron **0.0–0.1%**
(summed across its processes), i.e. **<0.2% of one core**. This is a two-minute
idle sample, not a six-hour average.

### Target check

| Target | Result | Status |
|---|---|---|
| Two long-lived processes (no collaborator child) | Electron + Python backend | **Met** |
| Idle CPU ≤ 2% | <0.2% of one core in the short sample | **Met in the short sample; 6 h gate not run** |
| Total idle RAM ≤ 350 MB | ≈670–702 MiB | **Not met** |

The RAM target is not reachable with the current Electron + Chromium +
Python/mitmproxy stack: Chromium alone accounts for roughly 500 MiB, and the
backend is ~172 MiB before any scan. Reaching 350 MiB would require replacing
the shell (for example a native/Tauri window or an external browser) or
removing large backend components, not a timer or polling tweak. This is
reported as a measured limitation, not hidden behind a different metric.

## 7. Reproduce

```bash
# OWASP (target must already be running on https://127.0.0.1:8443)
OWASP_BASE_URL=https://127.0.0.1:8443 OWASP_CONCURRENCY=8 \
  node benchmarks/run-owasp-benchmark.mjs

# Format/exploit/hand-off lab; the compose lab must be built and healthy first
docker compose -f benchmarks/lab/docker-compose.yml build lab runner
docker compose -f benchmarks/lab/docker-compose.yml up -d lab
NYX_DOCKER_LAB=http://127.0.0.1:18099 PYTHONPATH=backend \
  python -m pytest backend/tests/integration/test_format_matrix_docker.py -q

# Authorized passive-only sample (14 URLs on the current canonical site)
PYTHONPATH=backend python benchmarks/passive_scan.py \
  --base-url https://www.photosamo.com/ --max-pages 300 --rps 2 \
  --output benchmarks/results/photosamo-passive.json

# Lab targets (see benchmarks/README.md for Docker commands)
node benchmarks/run-lab.mjs

# Functional E2E
cd desktop && (cd ../frontend && npm run build) && npm run e2e

# Two-minute resource smoke; use 360 for the six-hour gate
cd desktop && NYX_SOAK_MINUTES=2 npm run soak
```

The exact reported matrix is in
`benchmarks/results/owasp-benchmark-chunked.json` and the lab matrix in
`benchmarks/results/lab.json` on the machine that ran them. They are ignored by
git; this document records the numbers, not a committed raw artifact.

## 8. How to read these numbers

- **Do not** call 89.54% "detection accuracy" in general. It is the OWASP
  Benchmark score for this target and this code snapshot.
- **Do not** compare the 28 feature checks with the 2,740 benchmark cases. One
  is functional coverage, the other is a labelled detection matrix.
- **Do not** quote the lab 100% as a general TPR. It is 13 cases.
- **Do not** claim the six-hour soak passed. The previous run was partial; the
  current two-minute runs pass and expose the real memory floor. The six-hour
  gate must be run and read separately.
- **Do not** turn the 14-URL passive sample into a site-wide clean bill of
  health. It has no authentication, no query-string fuzzing and no active
  probes; the AIOSEO note is a version-range advisory, not a confirmed exploit.
- The scanner code measured here is the code on
  `feat/production-readiness`; the 13 December UI/architecture work (hand-off,
  embedded collaborator, polling) does not change the detection matrix.
