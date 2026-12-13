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
vulnerability class.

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

## 4. Feature E2E

`cd desktop && npm run e2e` launches the real Electron shell, the real backend,
the real proxy and a synthetic local target. Last run: **28 passed, 0 skipped,
0 failed**.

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
| Attack Path | stored findings rendered as a bounded graph | **100 nodes, 142 edges** |
| Intruder | wordlist attack actually sent every payload | **45/45 requests** |
| Recommendations | card explains itself and prefills the target tool | `generate_exploit` |
| Reporter | JSON report generated from stored findings | **114 stored findings** |
| Terminal hand-off | script generated, helper not auto-executed | PowerShell |
| Verifier / Auto Exploit | baseline delta confirmed; real GET probes executed | 8 probes |
| A/B Test | IDOR flagged across two identities + anonymous | OK |
| OpenAPI import | endpoint inventory produced with warnings | OK |
| Match & Replace / Interceptor | form traffic rewritten; paused request edited and forwarded | trace persisted |
| QUIC | drop mode is default and HTTP/3 is not decrypted | OK |
| External target | real network request reached testfire.net | HTTP 200 |
| RoE deactivation | takes effect live without restarting the tool | OK |

The **114 stored findings** are not 114 distinct vulnerabilities: the synthetic
target intentionally returns many passive/active findings in one session. The
number proves that the reporter reads the stored session, not a detection rate.

### Visual check

These are real screenshots from the run, not mockups. The local `127.0.0.1`
target is the synthetic fixture.

![Site Map with directory discovery](screenshots/site-map-discovery.png)

![Attack Path graph](screenshots/attack-path.png)

The Site Map discovery run found `login`, `.env` and `robots.txt`. The Attack
Path screen reports 115 stored findings and 185 connections; the visible slice
is capped to the 100 highest-severity nodes. An edge is a correlation from
stored evidence, not proof that the chain was exploited. See
[`screenshots/README.md`](screenshots/README.md) for the exact provenance.

## 5. Resource footprint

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

## 6. Reproduce

```bash
# OWASP (target must already be running on https://127.0.0.1:8443)
OWASP_BASE_URL=https://127.0.0.1:8443 OWASP_CONCURRENCY=8 \
  node benchmarks/run-owasp-benchmark.mjs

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

## 7. How to read these numbers

- **Do not** call 89.54% "detection accuracy" in general. It is the OWASP
  Benchmark score for this target and this code snapshot.
- **Do not** compare the 26 feature checks with the 2,740 benchmark cases. One
  is functional coverage, the other is a labelled detection matrix.
- **Do not** quote the lab 100% as a general TPR. It is 13 cases.
- **Do not** claim the six-hour soak passed. The previous run was partial; the
  current two-minute runs pass and expose the real memory floor. The six-hour
  gate must be run and read separately.
- The scanner code measured here is the code on
  `feat/production-readiness`; the 13 December UI/architecture work (hand-off,
  embedded collaborator, polling) does not change the detection matrix.
