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
Running it correctly needs an adapter that maps each `/benchmark/<category>/BenchmarkTestNNNNN`
case to the right request and payload, then writes the expected result file.
Nyx does not have that adapter yet; a generic crawl is not a valid score.

The upstream runner is:

```bash
git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git
cd BenchmarkJava
mvn initialize
mvn clean package cargo:run -Pdeploy
# https://127.0.0.1:8443/benchmark/
```

During this pass `mvn -DskipTests package` succeeded (Tomcat 9 download, Java
25) but a standalone `cargo:run` returned HTTP 500: the HSQLDB init is bound to
the `package` phase and the database daemon must be alive for the web app. The
upstream `runBenchmark.sh` combines `initialize`, `clean package` and
`cargo:run`; that full startup was not completed here. **No OWASP score is
claimed.** Two blockers remain: the case-to-request adapter/scorer and a
verified full-stack startup.

## Reporting rules

- Always state the commit, target version, command and date.
- A scan that finds nothing is a result; do not hide it.
- Do not call a smoke test a benchmark score.
- Do not compare passive ZAP alerts with active Nyx findings without saying so.
- Keep raw results under `benchmarks/results/`; they are not committed.
