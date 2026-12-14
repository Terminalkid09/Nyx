# Benchmarks

These are reproducible checks, not marketing numbers. Every result names the
target, the exact requests, the Nyx version and the limits of the comparison.
The short interpretation for readers who do not need the raw method is in
[`../docs/BENCHMARKS.md`](../docs/BENCHMARKS.md).

## Juice Shop

```bash
docker run -d --name nyx-juice -p 3000:3000 bkimminich/juice-shop
node benchmarks/run-juice-shop.mjs
```

The harness launches the real Electron shell, creates a signed Rules of
Engagement scoped to `127.0.0.1`, and runs the active SQLi and XSS checks on
the product search parameter. It writes `benchmarks/results/juice-shop.json`
(ignored by git) with duration, probes, findings and the exact case list.

What it proves: Nyx can reach a real, deliberately vulnerable target, pass its
scope gate and persist findings. What it does **not** prove: full Juice Shop
coverage, a detection rate, or parity with another scanner.

The first run on 2026-12-09 found **0 SQLi**, because Juice Shop returns
`SQLITE_ERROR: near "UNION": syntax error` while the check only recognised the
Python `sqlite3.OperationalError` prefix. Adding the real driver signatures made
the same request produce one CWE-89 finding. The SQLite XSS case remains a
negative control: the search endpoint returns JSON, not an HTML sink, so a
browser XSS finding there would be a false positive. This is the kind of gap a
benchmark is supposed to expose.

## Lab suite (DVWA, bWAPP, Juice Shop, WebGoat)

```bash
docker run -d --name nyx-dvwa -p 4280:80 vulnerables/web-dvwa
docker run -d --name nyx-bwapp -p 4281:80 raesene/bwapp
docker run -d --name nyx-juice -p 3000:3000 bkimminich/juice-shop
node benchmarks/run-lab.mjs
```

`run-lab.mjs` is deliberately **not** the OWASP adapter. It logs in like a
user, fetches the live page, parses forms and the query string, and scans every
discovered input with one fixed web-injection profile. It never reads the
target source and never tells the scanner which parameter is the sink. A
scored case is a page with an expected CWE; a safe control is a page whose input
is ignored.

Current result: **DVWA 4/4, bWAPP 4/4, Juice Shop 2/2, 0 false positives**
on the scored cases (10 TP, 0 FN, 3 TN over 13 cases, TPR 100%, FPR 0);
WebGoat is an authenticated smoke (login + lesson menu) only, because its
lesson UI is a SPA over a JSON API with no stable HTML form to discover.
The exact table and the discovery counts are in
[../docs/MODULE_READINESS.md](../docs/MODULE_READINESS.md). This suite is a
real end-to-end check, not a statistical benchmark: it has few cases, and it
does not replace the OWASP ground truth.

## Format, exploit and hand-off lab (Docker)

`lab/` is a deliberately vulnerable Python stdlib target for the multi-format
layer. It binds only to `127.0.0.1:18099`; `docker-compose.yml` puts it on the
private network `nyx-format-lab`, and the test runner is a separate image.

```bash
docker compose -f benchmarks/lab/docker-compose.yml build lab runner
docker compose -f benchmarks/lab/docker-compose.yml up -d lab
NYX_DOCKER_LAB=http://127.0.0.1:18099 PYTHONPATH=backend \
  python -m pytest backend/tests/integration/test_format_matrix_docker.py -q
docker compose -f benchmarks/lab/docker-compose.yml down -v
```

Last local run: **58 passed in 25.86 s**. The matrix covers CMDi, SQLi and path
traversal across query, form, JSON, XML, multipart, GraphQL variables, cookie,
header and path locations (27 family×location combinations), 18 specialized
checks, signed CMDi/SQLi PoCs and signed interactive terminal hand-offs. The
hand-off tests type `id`, `pwd`, `recon`, `cd files`/`ls` and a raw payload for
every terminal mode; they run only inside the disposable runner, never on the
host. The command console keeps a `cd` chain across stateless requests. The same
generator opens a command prompt for CMDi and a raw-payload prompt for SQLi,
file, SSRF, template, XML, LDAP, XPath and NoSQL findings in the operating
system's terminal. CI runs the same suite in the **Format lab (Docker)** job. This is plumbing/exploit
verification, not a detection percentage.

## Passive scan of an authorized real site

The harness sends only GET requests, same origin, at most the configured page
count and rate. It does not submit forms, log in, guess paths or fuzz query
strings unless the operator explicitly changes the flags.

```bash
PYTHONPATH=backend python benchmarks/passive_scan.py \
  --base-url https://www.photosamo.com/ --max-pages 300 --rps 2 \
  --output benchmarks/results/photosamo-passive.json
```

On 13 December 2026 (owner-authorized), the run fetched **14 canonical URLs**,
ran **2,954 checks**, and found **14 findings, 0 critical, no confirmed SQLi,
XSS, CMDi, traversal, GraphQL or open redirect**. The real issues were missing
CSP, HSTS, X-Frame-Options, X-Content-Type-Options and Referrer-Policy; the
remaining items were a proxy `Server` header and cache-busting static assets
(informational). The version-aware fingerprint reported WordPress 7.2 and
AIOSEO 5.0.4; the latter is a version-range advisory, not an executed exploit.
Details and limits are in [../docs/BENCHMARKS.md](../docs/BENCHMARKS.md) section
5. The raw JSON is ignored by git.

## ZAP baseline

```bash
bash benchmarks/run-zap-juice-shop.sh
```

The script runs the official ZAP baseline container against the same Juice Shop
instance. On Windows/macOS it reaches the host through
`host.docker.internal`; on Linux it uses host networking. ZAP baseline is
passive by design, so its alert count is **not** directly comparable to Nyx's
active SQLi/XSS checks. Record it as a baseline, not as a winner.

## OWASP Benchmark

The OWASP Benchmark is a Java/Tomcat application with 2,740 scored test cases.
`run-owasp-benchmark.mjs` is a real adapter: it reads each case's declared
input location (parameter, header, cookie or body), sends the request to the
real active-scanner API, maps the returned findings only when they point at the
same input, and writes the expected TPR/FPR/score report. A generic crawl is
not used.

Upstream runner and adapter:

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git
cd BenchmarkJava
mvn initialize
mvn clean package cargo:run -Pdeploy
# https://127.0.0.1:8443/benchmark/

cd ../..
OWASP_BASE_URL=https://127.0.0.1:8443 OWASP_CONCURRENCY=8 \
  node benchmarks/run-owasp-benchmark.mjs
```

### Verified full run — 12–13 December 2026 (current tree)

- Code: branch `feat/production-readiness` (PR #14), Nyx 2.0.0. The scanner
  changes in this PR are the measured code; the exact commit is the one that
  carries this document.
- Target: local OWASP Benchmark 1.2 on `https://127.0.0.1:8443` (Tomcat 9 /
  HSQLDB), all 2,740 cases, 1,415 vulnerable / 1,325 safe.
- Result: **score 89.54%**, TPR 89.54%, FPR 0.00%.
- Confusion matrix: TP 1,267, FN 148, FP 0, TN 1,325.
- The 2,740 cases ran in eleven category groups, each with a fresh Electron/Nyx
  process, and were merged by case name. The path-traversal group was
  re-measured on 13 December after its payload list stopped naming a benchmark
  file; the other ten groups are from 12 December. No case is counted twice and no
  transport-error case is included. The Electron harness now retries one stale
  API token after a backend restart; that is a harness robustness fix, not a
  detection change.
- This is a **hybrid** score: hash and cryptography are source-assisted (the
  benchmark writes the digest/ciphertext to a file it never serves); the other
  nine categories are DAST. It is not pure DAST and not evidence of parity with
  a commercial scanner.

| Category | TP / vulnerable | TPR | FP | Note |
|---|---:|---:|---:|---|
| Hash | 129 / 129 | 100.00% | 0 | hybrid-source |
| Cryptography | 130 / 130 | 100.00% | 0 | hybrid-source |
| Weak randomness | 218 / 218 | 100.00% | 0 | DAST |
| Trust boundary | 83 / 83 | 100.00% | 0 | DAST |
| Secure cookie | 36 / 36 | 100.00% | 0 | DAST |
| XSS | 246 / 246 | 100.00% | 0 | DAST |
| LDAP | 27 / 27 | 100.00% | 0 | DAST |
| XPath injection | 15 / 15 | 100.00% | 0 | DAST |
| Path traversal | 107 / 133 | 80.45% | 0 | DAST, documented limit |
| SQL injection | 212 / 272 | 77.94% | 0 | DAST |
| Command injection | 64 / 126 | 50.79% | 0 | DAST |

What improved since the 85.65% run: XSS 225→246, LDAP 24→27, secure cookie
35→36, XPath 9→15, path 77→107, SQLi FP 1→0, and the overall matrix has no
transport-error cases. The remaining 148 false negatives are concentrated in
sinks that do not return observable output: 60 SQLi cases are write-only
(`batchUpdate`), stored-procedure or parameter-name/enumeration guards; 62
command-injection cases pass the input as an environment array; 26 path cases
write a file and echo no content or resolve a path that does not exist. These
are documented black-box limits, not padded with findings. Eight of eleven
categories are at or above 85%; path traversal, SQLi and CMDi are below it
because the ground-truth cases themselves are unobservable over HTTP, not
because the check is tuned to the benchmark. The path-traversal payload list
names no benchmark file: the short writable paths use random names, so the
cases that only prove a write through the benchmark's own test file stay
missed instead of being detected with target knowledge.

Limits: one run, one machine, one target version; no statistical confidence
interval; the adapter is part of this repository, so its request mapping is
reviewed as test code. The target address and lab setup are not reproducible
from this repository alone. A single long-lived process was not used; the
category-group process lifetime is separate from the detection score and the
6-hour all-component soak remains a release gate; 72 hours is optional. The
command-injection chunk was run before
the final SQLi false-positive fix; CMDi does not share that code path, but the
run is not one atomic process.

## Functional E2E and resource baseline (14 December 2026)

`cd desktop && npm run e2e` runs the real Electron shell, backend and proxy
against `desktop/demo/target_server.py`. CI reaches **28/28 checks, 0 failed**
when testfire.net is reachable. The 14 December local run was **27 passed, 1
skipped, 0 failed** because the host could not reach the internet; the external
testfire.net check was the skip. The suite covers Repeater, Interceptor,
WebSocket pause/edit/forward, active scanner, Crawler (**7 URLs, 3 forms**),
Site Map directory discovery (**3 paths**), Attack Path (**95 connected nodes
of 98, 151 edges**), Intruder (**45/45 payload requests**),
Recommendations, Reporter (**98 stored findings**), terminal hand-off,
differential verifier, Auto Exploit (**8 probes**), A/B Test, OpenAPI import,
Match & Replace, QUIC policy, external testfire.net and live RoE deactivation.
These are functional results, not a detection rate.

`cd desktop && NYX_SOAK_MINUTES=2 npm run soak` passed four samples with no
failures. Windows 11, source Electron + source backend: Electron **498–528
MiB** working set (hardware acceleration disabled; 550–588 MiB before) and
Python backend **172–174 MiB** RSS, i.e. **≈670–702 MiB total** and <0.2% idle
CPU in the short window. The **≤350 MB total target is not met**: Chromium alone
is about 500 MiB and the backend about 172 MiB. This is a documented stack
limit, not a passing gate. The six-hour soak is a separate release gate and was
not completed on this tree.

## Reporting rules

- Always state the commit, target version, command and date.
- A scan that finds nothing is a result; do not hide it.
- Do not call a smoke test a benchmark score.
- Do not compare passive ZAP alerts with active Nyx findings without saying so.
- Keep raw results under `benchmarks/results/`; they are not committed.
