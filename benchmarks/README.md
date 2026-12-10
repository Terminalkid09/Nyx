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

### Verified full run — 10 December 2026

- Code: `8d3b98d` (`feat/production-readiness`) plus the packaging/test fixes
  through `fc4b631`, Nyx 2.0.0.
- Target: local OWASP Benchmark 1.2 on `https://127.0.0.1:8443` (Tomcat 9 /
  HSQLDB), 2,740 cases, concurrency 8, duration 2,272 s.
- Result: **score 20.92%**, TPR 20.92%, FPR 0.00%.
- Confusion matrix: TP 296, FN 1,119, FP 0, TN 1,325.
- Detections by category: SQLi 123/272, XSS 107/246, command injection 38/126,
  secure cookie 22/36, XPath injection 6/15.
- Path traversal and LDAP remain 0: the Benchmark write-only traversal cases
  do not return file contents, and its LDAP endpoint returns HTTP 500 before
  a filter is evaluated. Those are stated as limitations, not hidden.

The previous full run on `f3c29be` scored 14.77% (TP 209); the delta comes from
baseline-calibrated TRUE/FALSE checks and broader context payloads, not from
adding categories solely to move the score. The score stays low because the
adapter deliberately counts **unsupported categories as false negatives**
(hash, crypto, weak randomness and trust boundary are 585 vulnerable cases).
It is not evidence of parity with a commercial scanner. The useful signal is
that the checks it does claim produced **zero false positives** on 1,325 safe
cases; the full JSON is under `benchmarks/results/` (git-ignored).

Limits: one run, one machine, one target version; no statistical confidence
interval; the adapter is part of this repository, so its request mapping is
reviewed as test code. The target address and lab setup are not reproducible
from this repository alone. The 38-minute runtime includes the calibrated
blind checks' baseline and TRUE/FALSE probes.

## Reporting rules

- Always state the commit, target version, command and date.
- A scan that finds nothing is a result; do not hide it.
- Do not call a smoke test a benchmark score.
- Do not compare passive ZAP alerts with active Nyx findings without saying so.
- Keep raw results under `benchmarks/results/`; they are not committed.
