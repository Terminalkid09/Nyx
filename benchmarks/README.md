# Benchmarks

These are reproducible checks, not marketing numbers. Every result names the
target, the exact requests, the Nyx version and the limits of the comparison.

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

### Verified full run — 12 December 2026

- Code: `b9f4922` (`feat/production-readiness`), Nyx 2.0.0.
- Target: local OWASP Benchmark 1.2 on `https://127.0.0.1:8443` (Tomcat 9 /
  HSQLDB), all 2,740 cases, 1,415 vulnerable / 1,325 safe.
- Result: **score 85.65%**, TPR 85.65%, FPR 0.00%.
- Confusion matrix: TP 1,212, FN 203, FP 0, TN 1,325.
- The 2,740 cases ran in category groups, each with a fresh Electron/Nyx
  process, and were merged by case name. The first single-process attempt
  stopped after 1,289 cases when the backend process died (Windows wrote a
  `python.exe` crash dump at 19:34 on 11 Dec); the Electron shell then quit.
  Those 1,451 transport-error cases are not part of this score. No case is
  counted twice.
- This is a **hybrid** score: hash and cryptography are source-assisted (the
  benchmark writes the digest/ciphertext to a file it never serves); the other
  nine categories are DAST. It is not pure DAST and not evidence of parity with
  a commercial scanner.

| Category | TP / vulnerable | TPR | FP |
|---|---:|---:|---:|
| Hash | 129 / 129 | 100.00% | 0 |
| Cryptography | 130 / 130 | 100.00% | 0 |
| Weak randomness | 218 / 218 | 100.00% | 0 |
| Trust boundary | 83 / 83 | 100.00% | 0 |
| Secure cookie | 35 / 36 | 97.22% | 0 |
| XSS | 225 / 246 | 91.46% | 0 |
| LDAP | 24 / 27 | 88.89% | 0 |
| SQL injection | 218 / 272 | 80.15% | 0 |
| XPath injection | 9 / 15 | 60.00% | 0 |
| Path traversal | 77 / 133 | 57.89% | 0 |
| Command injection | 64 / 126 | 50.79% | 0 |

What improved: hash/crypto went from unsupported to 100% under the labelled
hybrid mode; weak randomness and trust boundary are 100% DAST; path traversal
went from 7 to 77 with the reflected-path check; XSS gained truncated-tag
reflection handling; command injection gained Windows arithmetic probes.

The remaining 203 false negatives are concentrated in sinks that do not return
observable output: 56 path cases write a file and echo no content or resolve a
path that does not exist; 62 command-injection cases pass the input as an
environment array; 54 SQLi cases are stored-procedure/enumeration guards; 6
XPath cases are header/cookie/enumeration inputs; 21 XSS cases filter or
re-encode the payload. These are documented as black-box limits, not padded
with findings.

Limits: one run, one machine, one target version; no statistical confidence
interval; the adapter is part of this repository, so its request mapping is
reviewed as test code. The target address and lab setup are not reproducible
from this repository alone. The 4,440-second total includes app startup per
group and the calibrated baseline/control probes. A single long-lived process
did not survive the whole run; the native backend crash is separate from the
detection score and remains an open release gate.

## Reporting rules

- Always state the commit, target version, command and date.
- A scan that finds nothing is a result; do not hide it.
- Do not call a smoke test a benchmark score.
- Do not compare passive ZAP alerts with active Nyx findings without saying so.
- Keep raw results under `benchmarks/results/`; they are not committed.
