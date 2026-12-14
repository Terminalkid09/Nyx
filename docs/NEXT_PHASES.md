# Delivered depth: scans, wordlists, crawler and interceptor

> Status: **implemented**, 2026-12-08. The workbench foundation (one record, one
> executor, one history) is in place and the phases below shipped. This document
> is kept as the design record and the acceptance checklist, not as a roadmap of
> unbuilt work. Section 13 is the forward-looking coverage plan added on
> 2026-12-11; it is explicitly marked as proposed. Sizes are relative (S/M/L),
> not calendar estimates.

## What shipped in this pass

- Normalized `RequestContext` for query, form, multipart, JSON, XML, cookie,
  header, path and GraphQL-style bodies, plus first-class finding metadata.
- Active matrix with baseline, benign control and confirmation; passive findings
  enriched with location/parameter/confidence.
- Shared wordlist catalog API and picker used by Intruder, Content Discovery and
  Scanner payload selection.
- Crawler canonical URLs, durable checkpoints, SPA/network endpoint inventory,
  Site Map review and selected-branch scan handoff.
- Interceptor request/response editing, diff, forward-all/drop-all and TTL;
  Match & Replace preview, per-request trace and response rewrite.
- Reliable `source=browser` tagging through a per-boot token, with the token
  stripped before storage; Pause capture now stops the manual proxy logger but
  leaves transparent MITM capture running.
- A real browser demo that records a WebM and asserts `source=browser`.

The remaining limits are listed at the end of this document.

## 0. What is already there

| Area | Current foundation | The gap that blocks depth |
|---|---|---|
| Passive scan | 200+ checks, per-check timeout, bounded duplicate cache, CVSS mapping, persistent findings; findings now carry location/parameter/payload/confidence/evidence id/details | Remaining limit: not every legacy check knows its parameter yet; checks without context stay query-only until migrated |
| Active scan | `run_checks` + registry, scope/RoE/stealth gates, persistent queue, normalized parameter matrix across query/form/multipart/JSON/XML/cookie/header/path, baseline + control + confirmation, cross-scan dedupe | Remaining limit: legacy checks still declare query locations; the matrix driver is used by the new families (XSS/SQLi/SSTI/LFI/open redirect) and migrates the rest in waves |
| Wordlists | Shared `/api/wordlists` catalog used by Intruder and Content Discovery: category, description, source/license, SHA-256, line count, duplicate count, preview with line numbers, compose and request estimate; custom upload with limits | Remaining limit: a sidecar manifest for every bundled list and a multi-select picker in Scanner are follow-ups; current metadata falls back to filename categories when no manifest entry exists |
| Crawler | Playwright Chromium → Edge/Chrome → BFS fallback; per-URL scope/RoE; robots/sitemap; forms; login macro; canonical URLs; durable checkpoints/resume; SPA/network endpoint inventory; Site Map review + selected-branch scan handoff | Remaining limit: no distributed crawl; per-host rate budget is bounded but not a full scheduler; destructive form actions stay opt-in |
| Interceptor | `InterceptorEngine` pauses request/response flows, edits method/URL/status/headers/body, diff against original, forward, forward-all, drop, drop-all, TTL expiry, persistence, matched-rule reason | Remaining limit: WebSocket interception is still a follow-up; TTL is enforced by the engine but not shown as a per-item countdown in every view |
| Match & Replace | Ordered rules, request/response scope, regex or literal, enable/disable, rule refresh; preview before saving, per-request before/after trace, response body/header/status rewrite | Remaining limit: trace is in-memory and bounded to the last 100 applications; it is diagnostic, not a permanent audit table |
| Browser/capture | Docked browser with persisted tabs, capture badge, token-aware capture endpoint, loopback proxy; browser-originated flows tagged `source=browser` by a per-boot token stripped before storage; Pause capture stops the manual proxy logger while transparent MITM keeps running | Remaining limit: the token is per boot, not per tab; a user who extracts it from the browser partition could spoof the facet, but cannot bypass auth or scope |

The last row was the consistency gap that made the Browser filter unreliable;
the token fix shipped. Phase 7 keeps the regression test.

## 1. Design rules for every phase

1. **One normalized request context.** Passive and active checks must consume
   the same parsed view of a request; no check should re-implement query/form/
   JSON parsing.
2. **Evidence before volume.** A new check ships with a local fixture, a
   negative fixture, an evidence sample and a confidence level. A bigger count
   is not an acceptance criterion.
3. **Every outbound request stays behind scope + RoE + stealth.** The crawler,
   scanner, intruder and interceptor forward path are not exceptions.
4. **Bounded by default.** Payload count, response size, stored evidence,
   concurrency and queue depth all need explicit caps and metrics.
5. **No destructive probes by default.** Methods and payloads that can mutate or
   delete data stay opt-in and are clearly marked.
6. **The record is the contract.** Every result links back to a `Request` row
   (source + parent_id when applicable); a finding without reproducible evidence
   is not done.
7. **Do not absorb issues #6/#7.** Packet retention/protocol coverage remain
   with their assigned owner. This plan does not silently implement them.

## 2. Phase 1 — Normalized context and honest findings (foundation)

**Size: M. Depends on: nothing. Blocks: Phases 2–4.**

### 2.1 Add the context model

Create `modules/scanner/context.py` (name is illustrative) with:

```text
RequestContext
  method, scheme, host, port, path, url
  query: list[ParameterRef]          # preserves duplicates and order
  form: list[ParameterRef]           # application/x-www-form-urlencoded
  multipart: list[ParameterRef]      # field name, filename, content type
  json: list[ParameterRef]           # JSON pointer + value type
  xml: list[ParameterRef]            # XPath/name where derivable
  cookies: list[ParameterRef]
  headers: list[ParameterRef]        # case-insensitive name, original case
  path_params: list[ParameterRef]    # only when a route template exists
  graphql: {operation, variables}    # when content-type/body says GraphQL
  body: text | bytes | parsed view
  response: status, headers, cookies, body text/bytes, content type

ParameterRef
  location: query | form | multipart | json | xml | cookie | header | path | graphql
  name, pointer, original_value
  occurrence (for duplicates), encoding
```

`RequestContext.from_event(event)` is the only adapter. Existing checks keep
working through a compatibility shim that exposes the old `event` dict; new
checks use the context. This avoids a flag day across 200+ checks.

### 2.2 Make findings first-class

Extend `CheckResult` and the persisted finding with:

- `location` and `param` (already partially present on `CheckResult.param`);
- `payload` / mutation summary and `encoder`;
- `confidence` (`confirmed`, `firm`, `tentative`);
- `evidence_request_id` / `evidence_response_id` (the request that proved it);
- `baseline` reference for differential checks;
- `metadata` JSON for check-specific details (JSON pointer, header name,
  redirect hop, OAST token, matched signature).

Prefer a single additive `Finding.metadata` JSON column over ten sparse columns;
promote a field to a real column only when it is filtered or joined. Add the
Alembic migration, API schema fields and a read-only detail section in the UI
(location, parameter, payload, confidence, evidence diff). Backfill is not
required; old findings simply have empty metadata.

Change dedupe to:

```text
module | weakness (CWE or title) | location | parameter | URL | payload_hash
```

The current `module|identity|param|url` key is already better than title-only,
but it cannot distinguish a query parameter from a JSON field with the same
name. Add a migration-safe `dedupe_key` version so old and new rows do not
silently collide.

### 2.3 Acceptance

- A fixture capture with query, form, JSON, cookie, header and path inputs
  produces a context with the correct `ParameterRef.location` for each.
- Existing passive/active tests pass through the compatibility adapter.
- New findings always have `location`/`param` when the check knows them and a
  confidence value.
- Re-running the same scan does not duplicate findings; two different
  locations with the same parameter name remain distinct.
- No increase in request count for existing checks.

## 3. Phase 2 — Passive depth: more fields, better evidence

**Size: L. Depends on: Phase 1. Can run in parallel with Phase 3 after the
context lands.**

The goal is not "more regexes". It is to let existing checks see the fields
they currently miss, and to make each result explain itself.

### 3.1 Field matrix

| Source | Fields to normalize | Example checks unlocked |
|---|---|---|
| Request line | method, scheme, host, port, path segments, raw query, HTTP version | method override, HTTP/0.9/2 downgrade, path traversal, host header, cache deception |
| Query | duplicate names, blank values, encoded separators, parameter order | HPP, open redirect, SQLi/XSS reflection, mass assignment |
| Body | form fields, JSON pointers, XML nodes, multipart names/filenames, GraphQL operation/variables, charset, compression | JSON XSS/SQLi, XXE, mass assignment, upload misconfig, GraphQL depth/batching |
| Headers | original case, duplicates, `Host`, `Origin`, `Referer`, `Authorization`, `Cookie`, `Content-Type`, `Accept`, client hints, forwarding headers | CORS, CSRF, host injection, auth scheme, cache key, IP disclosure |
| Cookies | name/value/flags/domain/path, duplicate names, `__Host-`/`__Secure-` | cookie tossing, insecure flags, session URL, JWT in cookie |
| Response | status/reason, all headers, `Set-Cookie`, redirect chain, content type/charset, body text/DOM/JSON/XML, length, timing | CSP/CORS/HSTS/cache, directory listing, error/stack traces, secrets, reflection context, soft-404 |
| Derived | normalized URL, registrable domain, reflected canary, response similarity to baseline, entropy of tokens | confidence scoring, dedupe, differential checks |

### 3.2 Check waves

Do not rewrite all checks at once. Move by family, each behind the context
adapter:

1. **Transport and headers** (HSTS, CSP, CORS, cache, cookies, clickjacking,
   host/origin, methods).
2. **Content and reflection** (HTML/JS/JSON/XML contexts, error signatures,
   directory listing, source maps, secrets).
3. **Auth and session** (JWT, CSRF, session rotation, login over HTTP, password
   autocomplete, reset tokens).
4. **API and data** (GraphQL, OpenAPI, mass assignment, NoSQL/SQLi indicators,
   prototype pollution, XXE).
5. **Business logic** (price/quantity, negative values, step skipping, coupon
   races) — mark as heuristic unless a control request confirms it.

Every moved check needs:

- a positive fixture and a negative fixture;
- a stable evidence excerpt (request line, parameter, response delta);
- a confidence rationale (reflection + execution, two independent signals,
  etc.);
- a bounded response read (no scanning a multi-GB body).

### 3.3 UI and API

- Passive findings: filter by location, confidence, module, host and triage
  state; group by endpoint + parameter.
- Detail: show the parsed request/response diff and a "replay evidence" action
  through the existing workbench executor.
- `GET /api/findings/passive/stats` gains per-location/confidence counters.

### 3.4 Acceptance

- A matrix fixture (query/form/JSON/header/cookie/path) yields the expected
  location for every finding, with no duplicate findings for the same proof.
- A false-positive corpus (benign pages with the same headers) does not produce
  new high-severity findings.
- Passive analysis of a repeated response stays deduplicated; p95 added latency
  per response is measured and documented.
- No check reads an unbounded response body.

## 4. Phase 3 — Active depth: one parameter matrix, confirmation first

**Size: L. Depends on: Phase 1 (and benefits from Phase 2's field matrix).**

### 4.1 Parameter discovery

Build one discovery service used by scan-from-history, scan-from-URL and the
crawler:

- query, form, JSON pointers, XML nodes, multipart fields, cookies, headers,
  path segments and GraphQL variables;
- merge in OpenAPI parameters and HTML form fields when available;
- produce `ParameterRef` with a stable identity and an encoder per location;
- de-duplicate by `(location, pointer)` rather than by name.

Add an endpoint such as `GET /api/scanner/parameters?record_id=...` so the UI
can show what will be tested before a scan starts.

### 4.2 Mutation driver

Replace per-check query construction with a shared driver:

```text
for each ParameterRef:
    baseline = send(original)
    control  = send(benign canary)
    for payload in cap_payloads(check.payloads_for(location)):
        probe = send(mutate(original, ref, payload, encoder))
        compare(probe, baseline, control)
```

The driver owns:

- URL/form/JSON/XML/multipart/header/cookie/path encoding;
- request budget, per-host pacing and concurrency;
- scope/RoE/stealth re-check on every probe;
- retry/backoff on WAF/429/5xx, with a cap;
- response similarity, status/length/timing deltas and reflection checks;
- OAST token injection and correlation;
- evidence capture: baseline request id, probe request id, response ids.

Checks declare `locations` and payloads; they do not build the whole request.
Migrate in waves: high-signal families first (reflection/XSS, error-based and
time-based injection, SSRF/OAST, redirects, traversal, auth/IDOR), then the
long tail. Keep the old query-only path behind a feature flag until parity
tests pass.

### 4.3 Confirmation and confidence

- Never report a single anomalous response as `confirmed`. A confirmed finding
  needs a reproducible signal: a control response, a second independent
  payload, a time delay reproduced twice, or an OAST interaction.
- Store `baseline`, `control`, `probe`, `confidence`, `payload`, `encoder` and
  `evidence_request_id`.
- For time-based checks, measure with a control sleep and a repeat; use a
  threshold, not a single elapsed time.
- For WAF-protected targets, record the block and do not keep hammering.

### 4.4 Acceptance

- One scan tests at least query, form, JSON, cookie, header and path inputs
  against a local fixture, with the correct encoder and location on every
  finding.
- The same endpoint scanned twice does not duplicate findings.
- A negative control target produces no confirmed findings.
- Request volume per endpoint is bounded by the depth profile and is visible
  before the scan starts.
- Out-of-scope probes are refused before the socket opens and are counted in
  the job result.

## 5. Phase 4 — Shared wordlist catalog

**Size: M. Depends on: Phase 1 for finding metadata only; can start earlier.**

### 5.1 Catalog model

One service shared by Intruder/Fuzzer, Content Discovery and Scanner payload
selection. Metadata per list:

- `id`, `name`, `path`, `category`, `description`, `tags`;
- `lines`, `size_bytes`, `sha256`, `encoding`, `updated_at`;
- `source`, `license`, `attribution` (required for third-party lists);
- `preview` (first N non-comment lines), `has_duplicates`, `normalized_lines`;
- `builtin` / `custom`, `read_only`.

Do not read a 100k-line list for every UI render. Cache metadata and invalidate
on upload/delete/mtime change. Add a sidecar manifest for bundled lists instead
of guessing category/description from the filename.

### 5.2 Selection UX

- Search/filter by category, size, language and tag.
- Preview with line numbers and a duplicate count.
- Multi-select and compose (append lists, de-duplicate, preserve order).
- Estimated requests before starting:
  `lines × positions × attack type × encoders`.
- "Use in Intruder", "Use in Content Discovery", "Use as scan payloads" from
  the same picker.
- Custom upload with clear limits, encoding and license confirmation.
- Reject path traversal, non-`.txt`, empty and oversized lists; never follow
  symlinks outside the catalog.

### 5.3 Acceptance

- The same list is visible with identical metadata in Intruder, Discovery and
  Scanner.
- A 100k-line list previews in under 500 ms and metadata for the bundled
  catalog loads in under 100 ms on the demo machine.
- Duplicate lines are collapsed once, with the original count reported.
- The estimated request count matches the actual count for a small fixture.
- No list without a license/attribution can be marked bundled.

## 6. Phase 5 — Crawler that feeds the workbench

**Size: L. Depends on: Phase 1; benefits from Phase 4 for discovery.**

### 6.1 Capabilities

- **Scope**: include/exclude regex, subdomain policy, content-type exclusions,
  per-host concurrency/rate, max pages/depth/time. Re-check every discovered
  URL, not just the seed.
- **JavaScript**: wait for a configurable readiness signal (`networkidle`,
  selector, custom JS), capture `fetch`/XHR calls as discovered endpoints and
  record the initiating page.
- **Forms**: GET/POST, urlencoded/multipart/JSON, required fields, CSRF token
  handling, multi-step forms; do not submit destructive actions by default.
- **Auth**: login macro, cookie/session import from the browser profile,
  authenticated crawl context, logout/expiry detection.
- **Discovery sources**: links, forms, sitemap, robots, JS bundles, OpenAPI,
  well-known files, optional content discovery.
- **Resume**: checkpoint visited queue, depth, cookies and stats; resume after
  backend restart or app close.
- **Dedupe**: canonical URL (fragment, default port, trailing slash policy,
  query order) and content fingerprint; keep the first provenance.
- **Handoff**: crawl → review Site Map → select branches → passive/active scan.
  No automatic active scan of every discovered URL without operator approval.

### 6.2 Acceptance

- A local SPA fixture with client-side routes and a JSON API is discovered,
  including endpoints that only appear after JS execution.
- A form login is performed, the authenticated session is used for subsequent
  pages, and logout is detected.
- A crawl stopped mid-run resumes without re-visiting the completed queue.
- Out-of-scope links are recorded as blocked, not silently fetched.
- The Site Map shows which crawl/page produced each endpoint; scanning selected
  endpoints creates child records with `parent_id`.

## 7. Phase 6 — Interceptor and Match & Replace as a real queue

**Size: M. Depends on: Phase 1 (for evidence IDs); independent of scanner
depth.**

### 7.1 Interceptor

The engine already pauses request/response flows and can apply method, URL,
header and body edits on forward, drop, and expire after a TTL. The missing part
is the operator workflow:

- A queue view in Workbench: direction, method, host, path, rule, age, TTL.
- Request and response tabs with parsed and raw editing; diff against the
  original before forwarding.
- Forward, forward-all, drop, drop-all, and "forward without further
  interception".
- Rule builder: direction, scope/session, method, host/path regex, header/body
  match, content type, enabled, order; show which rule matched.
- Configurable TTL with a visible countdown; expiry produces a neutral 504 and
  an audit entry.
- Audit: who edited what, original vs forwarded bytes, linked history record.
- WebSocket interception is a follow-up, not part of this phase.

### 7.2 Match & Replace

- Preview/diff before saving a rule ("3 requests would change").
- Per-request trace: rule id, field, before/after, applied count.
- Rule ordering and enable/disable with a safe test action.
- Explicit scope: request/response, header/body/URL, literal/regex, host/path.
- Never rewrite operator traffic for proxy capture unless the rule is enabled
  and in scope; no silent changes.

### 7.3 Acceptance

- A paused request can be edited and forwarded; the target receives the edited
  bytes and history shows the original + modification audit.
- A paused response can be edited and returned to the client.
- Drop and TTL expiry release the client connection; no leaked paused flows.
- A Match & Replace rule shows the exact before/after on a test request and can
  be disabled without restarting the proxy.
- No interception rule bypasses scope/RoE.

## 8. Phase 7 — Workbench consistency and release polish

**Size: S/M. Depends on: Phases 1–6 for the final demo; can start now.**

- Browser/capture consistency is fixed: the shell injects the per-boot token,
  the logger validates it, and stores `source=browser` without trusting an
  arbitrary client header.
- Pause capture controls the manual proxy logger; transparent MITM flows keep
  running by design.
- Persist workbench filters, selection, scroll position, split sizes and the
  active tool per session; keep the browser tabs and panel-mount behavior that
  already works.
- Add an end-to-end test that covers: launch → UAC → local target → browser →
  history → Repeater → tool switch. The current `demo:browser` covers the proxy
  and persistence part; the installer/UAC part is still a manual checklist.
- Re-run backend, frontend type-check/test/build, desktop `node --check`, the
  three demos and a packaged install before tagging.

## 9. Order and dependencies

| Order | Phase | Why now | Size |
|---|---|---|---|
| 1 | Normalized context + finding metadata | Every later phase depends on it; prevents duplicate findings | M |
| 2 | Passive depth | Highest value per request; no new outbound traffic | L |
| 3 | Active parameter matrix | Turns existing checks into coverage across all input locations | L |
| 4 | Wordlist catalog | Shared by Intruder, Discovery and active scans; can overlap Phase 3 | M |
| 5 | Crawler depth | Feeds the scan queue with real endpoints and auth | L |
| 6 | Interceptor queue + M&R trace | Operator control and audit; independent of scan depth | M |
| 7 | Consistency + release | Closes the known gaps and proves the flow end to end | S/M |

Phase 4 can run in parallel with Phase 3 once the context model is stable.
Phase 6 can run in parallel with Phases 2–5 if the same engineer is not on the
scanner path. Do not start Phase 3 before Phase 1: otherwise the active scanner
will keep growing query-only checks that Phase 1 then has to migrate.

## 10. Metrics to watch

| Metric | Target |
|---|---|
| Findings with location/param/confidence | 100% of new findings; old findings may be empty |
| Duplicate findings across two identical scans | 0 |
| False positives on the benign corpus | No new high/critical; precision measured per family |
| Requests per endpoint per depth profile | Visible before scan; bounded and enforced |
| Passive p95 added latency per response | Measured and documented; no unbounded body read |
| Wordlist metadata load | < 100 ms for the bundled catalog; preview < 500 ms |
| Crawl resume | No re-fetch of completed queue entries; auth preserved |
| Interceptor TTL | Every paused flow released; no leaked connection |
| Out-of-scope outbound requests | 0; blocked attempts counted |
| Workbench tool switch | Browser URL, tabs, filters and selection preserved |

## 11. What remains after this pass

Delivered since this section was written (kept here so the plan does not claim
they are still missing):

- WebSocket interception, the per-window browser provenance token, the full
  multi-select picker in Scanner, and durable Match & Replace traces
  (`match_replace_traces`) are shipped.
- The packaging workflow installs the real package and smoke-tests the installed
  renderer. The full UAC → CA → LAN → scan path on an installed build remains a
  release-checklist item.

Open follow-ups, not hidden gaps:

- Migrate the remaining legacy active checks from query-only parsing to the
  shared matrix driver; the new families already use it.
- Complete the 6-hour all-component soak on a machine that stays awake and
  archive its report; the 72-hour run is optional.
- Close the remaining benchmark gaps in `benchmarks/README.md`; unsupported
  categories stay counted as false negatives until section 13 ships. The four
  missing benchmark categories (hash, crypto, weak randomness, trust boundary)
  and the existing-family gaps are planned there.
- Issues #6/#7 (packet retention and wider protocol coverage) stay with their
  assigned owner and are not part of this section.

## 12. Non-goals and risks

- **No check-count race.** Adding 50 regex checks without fixtures is worse than
  fixing the 20 checks that already exist.
- **No automatic exploitation.** OAST confirmation is allowed; data mutation,
  destructive methods and exploit chains stay opt-in.
- **No unbounded scanning.** Every new matrix multiplies request volume; the
  depth profile must cap payloads, parameters, concurrency and time.
- **No scope bypass for convenience.** The crawler, interceptor forward path and
  scanner driver all use the same gate.
- **No unlicensed wordlists.** Bundled lists need source, license and
  attribution; custom uploads must not silently become "bundled".
- **No fake demo.** The deterministic screenshots are documentation, not an E2E
  proof; `demo:browser` and the installed smoke remain separate.
- **Issues #6/#7 are out of scope.** Packet retention and wider protocol
  coverage stay with their assigned owner.

## 13. Coverage and maturity plan (2026-12-11)

> Status: **measured**, 2026-12-12/13. P1 (rare categories), the reflected
> path-traversal check, the header/cookie XPath probes and the non-query
> pass-through are implemented. The full 2,740-case benchmark is **89.54% TPR,
> 0 FPR** on the PR #14 tree, run as eleven category groups with a fresh
> Electron process per group. Hash/crypto are source-assisted, so the score is
> explicitly hybrid. Eight of eleven categories are at or above 85%; path
> traversal, SQLi and CMDi remain below because their remaining cases are not
> observable over HTTP.
> Every number comes from the current tree, the full report or the benchmark's
> `expectedresults-1.2.csv`.

### 13.1 Goal

The scanner must stop being strong only on the categories it already claims.
It must cover the four OWASP Benchmark categories that are currently counted as
false negatives, close the measured gaps in the existing families without
adding false positives, and bring every other feature area to a measured
readiness of at least 85/100 on a published rubric.

Definition of done for this plan:

- All eleven OWASP Benchmark categories have at least one check that can
  produce a reproducible finding: command injection, insecure cookie, LDAP,
  path traversal, secure cookie, SQL injection, trust boundary, weak
  cryptography, weak hash, weak randomness and XSS.
- The four new categories are confirmed on positive fixtures and stay silent on
  their safe cases. The benchmark adapter maps them instead of returning
  `covered: false`.
- False positives stay at **0** on the benchmark's 1,325 safe cases. A check
  that raises the score by flagging safe cases is a regression, not progress.
- Each feature area reaches **85/100** on the rubric in 13.4, with the evidence
  recorded in this document. The working target is 90; no area is declared
  ready from a build alone.
- Documentation, the generated module index, diagrams and the benchmark report
  are updated in the same change as the behavior.

### 13.2 The four missing benchmark categories

| Category | CWE | Vulnerable cases | Safe cases | Black-box signal | Layer |
|---|---|---|---|---|---|
| Weak hash | CWE-328/916 | 129 | 107 | Source-assisted: MD5/SHA-1 in a hash API, with `hashAlg1` property resolution; the benchmark writes the digest to a file that is not served over HTTP | source-assisted (hybrid) |
| Weak cryptography | CWE-327 | 130 | 116 | Source-assisted: DES/ECB/RC4 and other weak cipher transforms, with `cryptoAlg1` property resolution; TLS/cipher checks remain active | source-assisted (hybrid) |
| Weak randomness | CWE-330/338 | 218 | 275 | Response diagnostic/canary for a non-cryptographic RNG in a security context; replay the remember-me cookie once so the second page is observed | active |
| Trust boundary | CWE-501 | 83 | 43 | Session-stored input replay with a unique canary, value and parameter-name probes, and a one-character-trim tolerance | active |

Those four categories are **560 vulnerable cases**, the exact gap recorded in
`benchmarks/README.md`. The safe-case counts are the reason each check needs a
negative fixture and a control request: weak randomness alone has 275 safe
cases, more than its 218 vulnerable ones.

Implementation rules:

- **Hash/crypto are source-assisted, not response canaries.** The benchmark
  writes the digest/ciphertext to `testfiles/passwordFile.txt`, which is not
  served, so the vulnerable and safe responses are identical over HTTP. The
  adapter sends the case source to `POST /api/source-scan`; the backend reads
  only the supplied text and resolves `hashAlg1`/`cryptoAlg1`. A pure DAST run
  cannot see this category; the report labels the mode `hybrid-source`.
- **Crypto** does not claim that any ciphertext is breakable. It reports weak
  algorithm/transform evidence (DES, ECB, RC4) and keeps the existing TLS
  checks separate. A TLS finding keeps the existing TLS evidence path.
- **Weak randomness** needs a security context: an explicit RNG diagnostic or
  a weak RNG name within a short window of a token/session/cookie marker. A
  page that merely ships `Math.random()` in an animation is not a finding.
- **Trust boundary** is about trusting client-controlled identity or routing
  data, not about every header. A header that the target ignores is not a
  finding; the check probes both the value and the name of the selected input,
  and tolerates a server-side trim of the last character.
- No check may read a benchmark filename, case ID or expected CWE. The path
  check is generic (baseline + control + a decoded traversal in a file
  response); the adapter maps categories to check names. Source-assisted rules
  operate on the source text, not on case names.

### 13.3 Existing-family gaps

| Family | Current TP / vulnerable | Gap | Plan |
|---|---|---|---|
| SQL injection | 218 / 272 | 54 | Error, boolean and time variants across query/form/JSON/XML/header/cookie; stored-procedure and parameter-name cases remain taint-only and are not claimed as DAST |
| XSS | 225 / 246 | 21 | Context coverage, DOM/JS sinks, JSONP and attribute/script contexts; parameter-name and truncated-tag reflection are covered; filtered/re-encoded payloads remain |
| Command injection | 64 / 126 | 62 | Separator and encoding variants for Unix and Windows; env-array-only sinks are not observable black-box and are documented, not padded |
| Path traversal | 77 / 133 | 56 | The reflected-path check covers write/existence responses that echo a decoded traversal; sinks that echo nothing and paths that do not resolve remain a black-box limit |
| LDAP injection | 24 / 27 | 3 | Filter variants, encodings and error/boolean confirmation; remaining cases are parameter enumeration |
| XPath injection | 9 / 15 | 6 | Boolean and error variants with a control; remaining cases are header/cookie/enumeration inputs |
| Secure cookie | 35 / 36 | 1 | Flag combinations, `__Host-`/`__Secure-` prefixes and SameSite edge cases |

Order: SQLi, XSS and command injection first because they are the largest real
gaps; LDAP/XPath/cookie next because they are small and already have a working
signal. Path traversal is measured with the reflected-path check and the
remaining write-only/absent-path cases are documented, not padded.

Measured on 2026-12-12/13 on the PR #14 tree, all 2,740 cases, as category
groups with a fresh process per group and merged by case name: **TP 1,267, FN
148, FP 0, TN 1,325, TPR 89.54%**. Per category: hash 129/129, crypto 130/130,
weak randomness 218/218, trust boundary 83/83, secure cookie 36/36, XSS 246/246,
LDAP 27/27, SQLi 212/272, XPath 15/15, path 107/133, command injection 64/126.
The score is hybrid: hash/crypto are source-assisted. The 136 remaining false
negatives are 60 SQLi write-only/stored-procedure/enumeration cases, 62
command-injection environment-array cases and 26 write-only path cases; the
full breakdown is in [benchmarks/README.md](../benchmarks/README.md). The
detailed report is `benchmarks/results/owasp-benchmark-chunked.json`
(git-ignored) and the method/limits are in the same README. The live lab suite
(DVWA, bWAPP, Juice Shop) is recorded in
[MODULE_READINESS.md](MODULE_READINESS.md).

### 13.4 Feature maturity scorecard

Every feature area is scored 0–100 on the same rubric. A score needs evidence;
an unmeasured area starts at "not scored", not at 85.

| Criterion | Weight | What earns the points |
|---|---|---|
| Functional depth | 30 | The feature completes its job end to end, including the boring paths; no stub, no UI that writes to a dead endpoint |
| Tests | 20 | Unit/integration tests for the changed logic, plus E2E or live coverage where the feature is a user flow |
| Failure and recovery | 15 | Timeouts, retries, rollback, resume, bounded queues and a clear error state |
| Documentation | 10 | `FEATURES.md`, `ARCHITECTURE.md`, `MODULES.md` and the benchmark report agree with the code |
| UX and accessibility | 10 | Keyboard path, accessible name, empty/loading/error state, axe clean at serious/critical |
| Security and scope | 10 | Auth, token gate, scope/RoE, redaction and no new outbound bypass |
| Performance and bounds | 5 | Paging, caps, no unbounded memory or database growth |

Areas: capture/history, proxy/protocol, MITM and network, interceptor and
Match & Replace, scanner, discovery/crawler, manual tools, advanced tools,
automation/reporting, desktop/token/update, CLI/API/storage, docs/UX/a11y.
The network packet retention and wider protocol coverage items (#6/#7) remain
owned elsewhere; only the shipped MITM/capture path is scored here.

Known weak areas to close in this pass:

- **Scanner:** the four categories above and the measured family gaps; FPR 0.
- **Tests:** E2E flows for the critical paths, a CI job with a live local target
  and a `.live_test` subset; tests for `api_inspector`, `organizer` and
  `proxy_config`, which are currently under-covered.
- **Accessibility:** axe in CI at serious/critical, and accessible names for
  icon-only controls; the UX audit already lists the open items.
- **Sidebar:** split the 37 entries without hiding features, losing the filter
  or breaking keyboard navigation; the audit's finding #8 is still open.
- **Docs/diagrams:** keep the generated index fresh; state what the diagrams do
  not enumerate; refresh the demo after the soak.

### 13.5 Phases, order and verification

| Phase | Work | Size | Verification |
|---|---|---|---|
| P0 | Baseline scorecard: score every area with evidence, no code changes | S | Published table with file/test references; no invented score |
| P1 | Rare categories: hash, weak randomness, trust boundary, weak crypto, in that order (hash and random are the most black-box friendly; crypto is last because it is the easiest to overclaim) | L | Positive + negative fixture per category; focused pytest; benchmark adapter maps all four; FPR 0 on their safe cases |
| P2 | Existing-family gaps in the order in 13.3 | L | Focused pytest; benchmark delta per family; no FPR increase |
| P3 | E2E critical flows, CI live subset, axe and accessible names | M | `node e2e/run.mjs`; live CI job green; axe serious/critical zero; keyboard walkthrough |
| P4 | Sidebar split with no route loss | S/M | Route count unchanged; filter, shortcut and keyboard tests; screenshots reviewed |
| P5 | Docs/diagram sync and generated index | S | `generate_module_index.py` + `git diff --exit-code docs/MODULES.md`; counts match runtime |
| P6 | Demo quick/full and screenshots, after the soak | S | `npm run demo:quick` / `demo:tour`; dates and `docs/DEMO.md` updated |
| P7 | Full benchmark on the release commit and checklist update | M | 2,740 cases, published commit/target/command, confusion matrix and limits |

P0 blocks P1 and P2. P1 and P2 touch the same scanner tree, so they run in
order rather than as parallel edits. P3 and P4 can run in parallel with the
scanner work. P5 runs with every phase. P6 waits for the 6-hour all-component
soak. P7 is the last gate and is repeated on the final release commit.

Current state: P1 is implemented and tested (141 active checks; source-assisted
hash/crypto, active weak-random/trust-boundary, reflected path). P2 is partial
(XSS parameter names and truncated-tag reflection, non-query input pass-through,
path reflection, XPath header/cookie); SQLi stored-procedure/enumeration cases
and CMDi env-array cases are documented limits. P3 (E2E/axe/sidebar) and P6
(demo) are not started. P7 is measured at 89.54% and remains a gate to repeat on
the final release commit; the 6h soak gate is still open and the 72h run is
optional.

### 13.6 Acceptance and reporting rules

- A category is covered only when a real HTTP request produces a finding with
  `location`, `param`, `payload`, `confidence` and an evidence request id, and
  the same request on the negative fixture produces none.
- The benchmark report states commit, target, command, date, TP/FN/FP/TN and
  per-category detection. "Unsupported" disappears only when the adapter maps
  the category and the check actually detects it.
- The measured full benchmark is 89.54% TPR and 0 FPR on 2,740 cases. It is
  labelled hybrid because hash/crypto are source-assisted; do not present it
  as pure DAST. Eight categories are at or above 85%; path traversal, SQLi and
  CMDi are below it for documented, unobservable sink classes, not because the
  target was missed by a generic request.
- Do not add checks without a fixture, a control and a bounded request budget.
- Do not tune to benchmark names or expected CWEs. If a generic signal cannot
  separate the safe cases, the category stays a documented gap.

### 13.7 Decisions taken

1. **85–90% applies to both** the feature scorecard and the benchmark TPR, with
   FPR 0. A percentage below the range is reported as a gap, not rounded up.
2. **The benchmark target is numeric TPR**, not coverage-only. Categories whose
   behavior is not observable over HTTP are labelled `hybrid-source`; the
   report must state that the score is not pure DAST.
3. **Atomic commits on PR #14**, branch `feat/production-readiness`, target
   `dev-web`; no merge and no changes to `dev-network` in this pass.
4. **Sidebar split: Primary + Advanced**, preserving every route, the filter,
   shortcuts and keyboard navigation.
5. **axe gate: serious and critical fail**; lower-impact findings are reported
   but do not block.
6. **No attribution footer** on commits, per the project convention used in
   this branch.

These decisions are no longer blocking; the remaining work is implementation
and evidence.
