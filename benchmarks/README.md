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

### Verified full run — 11 December 2026

- Code: `1072e0a` (`feat/production-readiness`), Nyx 2.0.0.
- Target: local OWASP Benchmark 1.2 on `https://127.0.0.1:8443` (Tomcat 9 /
  HSQLDB), 2,740 cases, concurrency 8, duration 2,318 s.
- Result: **score 22.69%**, TPR 22.69%, FPR 0.00%.
- Confusion matrix: TP 321, FN 1,094, FP 0, TN 1,325.
- Detections by category: SQLi 123/272, XSS 107/246, command injection 38/126,
  secure cookie 22/36, LDAP 18/27, XPath injection 6/15, path traversal 7/133.
- Path traversal was 0 in the previous run. This target stores its test files
  ten levels below the working directory, and the old six-level probes could
  not leave it: the file read failed before any content reached the response.
  The probes now start ten levels up, which is why seven read-based cases are
  detected while the write-only sinks stay clean.
- LDAP was 0 in the previous run because that long-running Tomcat instance
  answered HTTP 500 for every value, including the benign baseline. On the
  restarted target the endpoint returns records, and the calibrated wildcard
  pair separates `*` from a non-existent identity with no findings on the 32
  safe cases.

The previous full run on `8d3b98d` scored 20.92% (TP 296). The delta is +7
path-traversal and +18 LDAP detections, not a change in how unsupported
categories are counted. The score stays low because the adapter deliberately
counts **unsupported categories as false negatives**: hash (129 vulnerable),
crypto (130), weak randomness (218) and trust boundary (83) are 560 vulnerable
cases. The coverage plan for those four categories is in
[`docs/NEXT_PHASES.md` §13](../docs/NEXT_PHASES.md#13-coverage-and-maturity-plan-2026-12-11).
It is not evidence of parity with a commercial scanner. The useful signal is that the checks it does
claim produced **zero false positives** on 1,325 safe cases; the full JSON is
under `benchmarks/results/` (git-ignored).

Limits: one run, one machine, one target version; no statistical confidence
interval; the adapter is part of this repository, so its request mapping is
reviewed as test code. The target address and lab setup are not reproducible
from this repository alone. Of the 133 path-traversal cases, 126 remain
undetected because the application writes the file and echoes only its path
(no content to confirm) or the path does not resolve on the host; they are not
counted as misses we can fix with a generic black-box probe. The remaining
LDAP, XPath and secure-cookie misses are real gaps in those checks. The
2,318-second runtime includes the calibrated blind checks' baseline and
TRUE/FALSE probes.

## Reporting rules

- Always state the commit, target version, command and date.
- A scan that finds nothing is a result; do not hide it.
- Do not call a smoke test a benchmark score.
- Do not compare passive ZAP alerts with active Nyx findings without saying so.
- Keep raw results under `benchmarks/results/`; they are not committed.
