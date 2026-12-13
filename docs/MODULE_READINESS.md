# Module readiness

Measured on **12–13 December 2026** on branch `feat/production-readiness` (PR #14),
Nyx 2.0.0. This page replaces the old "every module was exercised" claim: it
separates what has a reproducible score from what is only registry/test
coverage.

## What is measured

1. **OWASP Benchmark 1.2**: 2,740 ground-truth cases, 1,415 vulnerable and
   1,325 safe, grouped into the eleven families below. This is the only suite
   here with a per-case expected vulnerability and a false-positive corpus.
2. **Live lab suite**: DVWA 1.10, bWAPP 2.2 and OWASP Juice Shop, driven by
   `benchmarks/run-lab.mjs`. The harness logs in, fetches the live page, parses
   forms and the query string, and scans every discovered input. It never reads
   the target source and never receives the name of the sink.
3. **WebGoat**: authenticated smoke only (login, start page, lesson menu). Its
   lesson UI is a SPA over a JSON API and does not expose a stable HTML form to
   discover generically, so it is **not** counted as a scored case.

The registry contains 141 active and 211 passive checks. Every check is listed
in [MODULES.md](MODULES.md); the benchmark covers eleven families, not one live
case per check. No percentage below is an average over checks that were not
executed.

## OWASP Benchmark result

Full report: `benchmarks/results/owasp-benchmark-chunked.json` (git-ignored).
Method and limits: [benchmarks/README.md](../benchmarks/README.md).

| Family | CWE | TP / vulnerable | TPR | FP | Status |
|---|---|---:|---:|---:|---|
| Hash | CWE-328 | 129 / 129 | 100.00% | 0 | hybrid-source, ≥85% |
| Cryptography | CWE-327 | 130 / 130 | 100.00% | 0 | hybrid-source, ≥85% |
| Weak randomness | CWE-330 | 218 / 218 | 100.00% | 0 | DAST, ≥85% |
| Trust boundary | CWE-501 | 83 / 83 | 100.00% | 0 | DAST, ≥85% |
| Secure cookie | CWE-614 | 36 / 36 | 100.00% | 0 | DAST, ≥85% |
| XSS | CWE-79 | 246 / 246 | 100.00% | 0 | DAST, ≥85% |
| LDAP injection | CWE-90 | 27 / 27 | 100.00% | 0 | DAST, ≥85% |
| XPath injection | CWE-643 | 15 / 15 | 100.00% | 0 | DAST, ≥85% |
| Path traversal | CWE-22 | 107 / 133 | 80.45% | 0 | DAST, documented limit |
| SQL injection | CWE-89 | 212 / 272 | 77.94% | 0 | DAST, documented limit |
| Command injection | CWE-78 | 64 / 126 | 50.79% | 0 | DAST, documented limit |

**Overall: 1,267 TP, 148 FN, 0 FP, 1,325 TN, TPR 89.54%, FPR 0.00%.**
Eight of eleven families are at or above 85%; the overall target of 85–90% is
met. Path traversal is now below it because the probe no longer names the
benchmark's own `testfiles/passwordFile.txt`; that removal is deliberate and
the remaining write-only cases are counted as false negatives.

The score is hybrid because hash and cryptography are source-assisted; the
other nine families are DAST. It is not a pure-DAST result and not a claim of
parity with a commercial scanner.

### The 148 false negatives

They are not one generic "scanner missed it" bucket:

- **60 SQL injection**: 56 cases use a write-only sink (`batchUpdate`), a
  stored procedure (`prepareCall`), or a result set the page does not render;
  4 are parameter-name enumeration where the name itself is the guard. The
  response is identical for the vulnerable and safe inputs, so a black-box
  request cannot distinguish them.
- **62 command injection**: the input is passed as an element of an environment
  array (`Runtime.exec(args, env)`); the command output is never returned.
- **26 path traversal**: the handler writes a file and echoes no path, or
  resolves a path that does not exist on this host. The check no longer names
  the Benchmark's own test file, so a write proven only through that file is
  not counted.

These are documented limits, not benchmark-tuned misses. Adding a source rule
that recognises the exact sink in each case would raise the number but would
measure source matching, not HTTP detection; that is why it is not done here.
The 0 FP result is the constraint: a rule that flags the safe counterpart of
these sinks would be a regression.

## Live lab result

`benchmarks/run-lab.mjs` uses one fixed web-injection profile
(`active_sqli`, `active_sqli_variants`, `active_sqli_blind`, `active_xss`,
`active_xss_context`, `active_cmdi`, `active_path_traversal`,
`active_path_traversal_variants`) for every case. The profile is not chosen
from the expected CWE. The scanner receives only the base request built from
the live form/query and the input name it discovered.

| Case | Target | Expected CWE | Result | Notes |
|---|---|---|---|---|
| dvwa-sqli | DVWA 1.10 (`:4280`) | CWE-89 | TP | query input `id`; SQLi findings (active_sqli) |
| dvwa-xss-reflected | DVWA 1.10 (`:4280`) | CWE-79 | TP | query input `name`; reflected XSS (active_xss_context) |
| dvwa-cmdi | DVWA 1.10 (`:4280`) | CWE-78 | TP | form input `ip`; payload `; uname`, command output `Linux` (cmdi family) |
| dvwa-file-inclusion | DVWA 1.10 (`:4280`) | CWE-22 | TP | query input `page`; path traversal in a file-operation response (active_path_traversal_variants) |
| dvwa-safe-ignored | DVWA 1.10 (`:4280`) | � (safe control) | TN | input ignored |
| bwapp-sqli | bWAPP 2.2 (`:4281`) | CWE-89 | TP | query inputs `title` (active_sqli) |
| bwapp-xss | bWAPP 2.2 (`:4281`) | CWE-79 | TP | query inputs `firstname`/`lastname` (active_xss_context) |
| bwapp-cmdi | bWAPP 2.2 (`:4281`) | CWE-78 | TP | form input `target`; payload `; uname`, output `Linux` (active_cmdi) |
| bwapp-traversal | bWAPP 2.2 (`:4281`) | CWE-22 | TP | query input `page` (active_path_traversal_variants) |
| bwapp-safe-portal | bWAPP 2.2 (`:4281`) | � (safe control) | TN | no input discovered |
| juice-sqli-search | Juice Shop (`:3000`) | CWE-89 | TP | JSON search endpoint, SQLi (active_sqli) |
| juice-sqli-login | Juice Shop (`:3000`) | CWE-89 | TP | JSON login request, `email` parameter (active_sqli, auth bypass probe) |
| juice-safe-version | Juice Shop (`:3000`) | � (safe control) | TN | JSON version endpoint |
| webgoat | WebGoat (`:4282`) | � | not scored | authenticated smoke only (login, start page, lesson menu) |

Lab result: 10 TP, 0 FN, 0 FP, 3 TN over 13 cases (10 vulnerable, 3 safe), TPR 100%, FPR 0%. WebGoat is not a scored case.

The DVWA/bWAPP CMDi case needed two harness fixes that are part of the real
result: a form's POST body must include its submit button, and the same input
name must not remain in the query string of a POST form (otherwise the
injection helper targets the query copy and the server reads the untouched
body). Both are generic request-construction fixes, not target-specific
payloads.
The command-injection check also uses a short per-request HTTP timeout (3s)
so probes that a target never answers are dropped fast; without it the DVWA
CMDi case alone could take several minutes and starve the cases after it.

### Why this is not benchmark-shaped

- The input list comes from parsing the live HTML (forms, inputs, query
  parameters), not from the target source or a case name.
- The same eight checks run on vulnerable and safe controls; the expected CWE
  is used only to score the result, never to choose a check or a payload.
- The OWASP adapter is source-assisted for request construction because the
  Benchmark servlets hide their method and input location; that adapter is
  labelled as such. The lab suite is the independent, source-free check.
- The lab suite is small. It is evidence that the end-to-end path works on
  real, independently written applications, not a statistical replacement for
  the 2,740-case ground truth.

## Feature-area coverage

This page does not invent a score for the other product areas. The scanner has
a measured detection score; proxy, MITM, interceptor, crawler, manual tools,
reporting and desktop have their own tests and limitations, documented in
[TESTING.md](TESTING.md), [FEATURES.md](FEATURES.md) and
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md). A feature without an end-to-end
case is not claimed as measured.

## Reproduce

```bash
# OWASP Benchmark (target already running on https://127.0.0.1:8443)
OWASP_CATEGORIES=hash BENCHMARK_OUT=benchmarks/results/full-hash.json \
  node benchmarks/run-owasp-benchmark.mjs

# Lab targets (DVWA :4280, bWAPP :4281, Juice Shop :3000)
SCAN_CHECK_TIMEOUT_SECONDS=120 \
LAB_CHECKS=active_sqli,active_sqli_variants,active_sqli_blind,active_xss,active_xss_context,active_cmdi,active_path_traversal,active_path_traversal_variants \
  node benchmarks/run-lab.mjs
```

Do not quote a target or a percentage without the report file and the date.
