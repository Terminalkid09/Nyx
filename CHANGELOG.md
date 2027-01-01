# Changelog

All notable, user-visible changes to Nyx. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

> **Release scope.** The 2.0.0 production-ready claim covers every shipped
> component **except the WiFi AP join path**. That path is lab-ready, not
> field-proven: no real WiFi adapter, hostapd start or phone association has
> been tested. It stays in the build as a documented lab feature and is not
> part of the production-ready claim. See
> [docs/WIFI_AP_JOIN.md](docs/WIFI_AP_JOIN.md).

### Added

- **Sensors page (F-05 UI).** The `/sensors` screen creates one-time pairing
  codes with scope CIDRs and optional ports, lists paired Nyx Sensor agents
  with online state and forwarding/drop counters, inspects each sensor's
  buffered packets, decoded frames, QUIC and SMB connections, and revokes
  sensors after an inline confirmation. The page states the passive-only
  boundary (no active probes or scans) and polls sensor state every 5 seconds.
  Covered by component tests; the sidebar, command palette, tab bar, E2E route
  map and soak route list include the new route.
- **PCAPNG export.** `GET /api/network/export?format=pcapng` and the Network
  page's **Export .pcapng** link download buffered packets as PCAPNG. The
  default remains classic `.pcap`.
- **Expanded passive capture coverage: ICMPv6 and NDP/RA.** The Network page's
  passive pipeline decodes ICMPv6 echo/error messages and NDP/Router
  Advertisement metadata (target, prefix, flags, router lifetime, MTU and
  option types). IPv6 packet summaries include `next_header` and `hop_limit`;
  raw IPv6 datagrams without a decoded transport use `proto` `ipv6`. Packet
  summaries keep the transport protocol and add a `service` label for DNS,
  mDNS, LLMNR, DHCP, DHCPv6, QUIC and SMB ports; the default capture filter
  stays `tcp or udp or arp or icmp` and new protocols are opt-in.
- **SMB passive metadata.** SMB1/SMB2 traffic on TCP 139/445 is decoded from
  NetBIOS-framed messages and aggregated per TCP connection: dialect,
  command/status counts, message/byte counts, username/domain and share names
  (payloads are never stored). New `GET /api/network/smb`,
  `GET /api/sensors/{id}/smb` and the `smb_connections` status counter mirror
  the QUIC connection model.
- **STP and IGMP passive metadata.** STP configuration and topology-change
  BPDUs on 802.3 LLC expose root/bridge IDs, priorities, path cost, port,
  timers and topology-change flags. IGMP v1/v2/v3 queries, reports and leaves
  expose version, groups, v3 querier fields and group records with bounded
  source lists (64 addresses, full count preserved) and no payloads. Packet
  summaries label them as `proto` `stp` and `igmp`.
- **DNS service labels and DHCPv6 passive metadata.** DNS decoding now runs on
  UDP 5353 (mDNS) and UDP 5355 (LLMNR) besides port 53, and DNS frames include
  a `service` field (`dns`, `mdns`, `llmnr`); DNS over TCP stays on port 53.
  DHCPv6 on UDP 546/547 exposes only message type/name, hex transaction ID and
  hex client/server DUIDs (capped at 130 bytes), never leases, IA options or
  payloads.
- **Passive LAN capture toggles and visual filter.** The Network page adds six
  opt-in toggles (IPv6/ICMPv6 with `ip6 or icmp6`, DNS, DHCP/DHCPv6, SMB, STP,
  IGMP), all off by default so the default filter stays
  `tcp or udp or icmp or arp`. A **LAN protocols** preset enables all ten
  toggles, and a client-side visual filter
  (protocol chips plus free text for already-loaded packets/frames; IP/port
  text for streams) makes no extra backend calls. Frame summaries cover the
  new ICMPv6, DHCPv6, STP, IGMP and SMB metadata and DNS service labels.
- **WiFi AP routing and join controls.** The MITM screen exposes the AP SSID,
  WPA passphrase, an open-network option and an optional MAC allowlist, plus a
  **Scan nearby** list fed by `GET /api/mitm/wifi/networks` (`iw` on Linux,
  `netsh` on Windows). Clone an SSID the target already saved, with the same
  security type (WPA2 with its key, or open + open on Linux), and the device
  joins by itself; a new SSID always needs one manual selection, and a device
  already on another Wi-Fi keeps using that network. Nyx does not
  auto-connect arbitrary devices. A **captive portal** now listens on the AP
  gateway and answers the OS probe URLs (Android, Apple, Windows, Firefox),
  so the sign-in sheet opens the CA download page without a typed IP. Only the
  probe names and the gateway's port 80 stay local: all other HTTP/HTTPS still
  reaches the transparent proxy, and a busy port disables the portal without
  failing the AP. On Linux, AP start picks a /24 that does not overlap the
  uplink,
  NATs the AP subnet through the uplink, DNATs TCP 80/443 to the proxy on
  127.0.0.1 (`route_localnet`, so the proxy stays off the LAN) and rejects
  UDP/443 so QUIC clients fall back to TCP/TLS. While the AP runs, DHCP/ARP/NDP
  spoofing is skipped instead of racing the AP's own DHCP server. Config files
  (which hold the passphrase) live in a 0700 directory, are written 0600 and
  are deleted on stop; dnsmasq keeps no query log and no lease file. Teardown
  removes the rules and restores the address, forwarding and `route_localnet`.
  Windows still requires a hosted-network driver and ICS, and this machine's
  driver does not support it; open clones are Linux-only there. The AP path is
  verified only by offline unit tests (including a real loopback socket test of
  the captive portal) and a Linux network-namespace CI job; no live WiFi
  hardware test exists yet. Status: lab-ready, not field-proven. Full guide,
  limits and security notes: `docs/WIFI_AP_JOIN.md`.
- **Format-aware active probes.** The shared `RequestContext`/`inject_param`
  layer now applies CMDi, SQLi, blind SQLi, path traversal, XSS, SSTI, LDAP,
  XPath and related checks to query, form, JSON, XML (text and attributes),
  multipart, GraphQL variables, cookie, header and path inputs. GraphQL joins
  the matrix as a first-class location; time-blind probes are location-aware
  instead of query-only. Regression tests cover all nine locations and the
  GraphQL/XML edge cases.
- **Disposable Docker format lab.** `benchmarks/lab/` is an intentionally
  vulnerable stdlib target bound to `127.0.0.1:18099` on the private
  `nyx-format-lab` network. The 58-test matrix covers 27 family×location
  combinations, 18 specialized checks, signed CMDi/SQLi PoCs and a signed
  interactive terminal hand-offs executed only inside the runner, including
  `cd` persistence and one raw-payload console for every terminal mode. The
  **Format lab (Docker)** CI job runs it on Ubuntu; the app is not shipped.
- **Version-aware passive fingerprint.** The technology check now keeps
  `<meta name="generator">` values and WordPress plugin slugs, so an operator
  can map an exposed CMS/plugin to a concrete CVE range instead of only seeing
  "WordPress".
- **Interactive terminal hand-off for Auto Exploit.** `POST /api/auto-exploit/handoff`
  validates the finding URL/parameter and returns a PowerShell, bash or zsh
  REPL script with the target, injection and `nyx-inject` helpers. The desktop
  shell opens the operating system's terminal (PowerShell, Terminal or the
  Linux emulator) on it; it never builds a terminal inside Nyx and never sends
  a target command automatically. CMDi gets a command prompt; SQLi, path
  traversal/LFI, SSRF, SSTI, XXE, LDAP, XPath and NoSQL get a raw-payload
    prompt, so the operator can keep enumerating after the first confirmation.
  The command console keeps a `cd` chain and prepends it to every stateless
  request, so `cd files` followed by `ls` stays in that directory. The Auto
  Exploit screen exposes **Open terminal** before a PoC is generated or
  executed; the curl/Python/JavaScript/HTML choices remain output formats for
  code generation, not console modes. The script is HMAC-signed with a per-boot
  secret shared only by the backend and the Electron main process, and the CWE
  is sanitized, so a compromised renderer cannot use the bridge to run its own
  script.
- **Explicit accept-any-target RoE profile.** The Rules of Engagement form has
  an **Accept any target (*)** checkbox that signs a profile with the wildcard
  target. Exclusions, the time window and rate limit still apply, so a lab or
  an authorized broad engagement can open a hand-off without editing raw
  patterns, while the signature and the audit trail remain intact.
- **Recommendations explain themselves.** Cards now carry `why`, confidence and
  known limits; clicking prefills URL, parameter, finding and request id in
  AutoExploit, Intruder, Crawler and Content Discovery instead of making the
  operator retype context.
- **Embedded OAST collaborator.** DNS/HTTP listeners run as asyncio servers in
  the backend process (`backend/modules/collaborator/embedded.py`), started and
  stopped by the backend lifespan. The desktop shell no longer spawns, tracks
  or kills a `nyx-collaborator` process. The Go server remains a reference
  standalone deployment.
- **Site Map directory discovery.** The Site Map page now exposes a wordlist,
  extensions, start/stop controls and a live results table backed by
  `/api/content-discovery`, in addition to the crawl inventory.
- **Shared empty state** for list screens (WebSocket messages/viewer, passive
  findings, Auto Exploit, Recommendations, crawler/Site Map lists, Intruder
  results, Attack Path) with a clear next action.
- **Desktop functional E2E** expanded to 28 checks: Crawler, Site Map
  directory discovery, Attack Path graph, Intruder, Recommendations, Reporter,
  terminal hand-off, A/B, OpenAPI, WebSocket, Interceptor, Repeater, scanner
  and verifier.
- Active scanner coverage for the four OWASP Benchmark categories that were
  previously unsupported: weak hash, weak cryptography, weak randomness and
  trust boundary. Hash/crypto are source-assisted because the benchmark writes
  the digest/ciphertext to a file that is not served; weak randomness and trust
  boundary are black-box checks with a canary and a baseline.
- `POST /api/source-scan` analyzes caller-supplied source text (1 MB/file,
  50 files, 5 MB total) for weak hash/crypto, weak-random and trust-boundary
  patterns, including `hashAlg1`/`cryptoAlg1` property resolution. The backend
  reads only the supplied text, never a path from the payload.
- `active_path_traversal` confirms a reflected traversal in a file-operation
  response with a benign control; it does not claim a file read when the
  response only shows a path or an existence check.
- Checks can declare `supported_locations`; the scanner now passes a selected
  cookie/header/form/JSON/XML/multipart input to checks that support it instead
  of running them with an empty query list.

### Changed

- The production `docker compose` stack is now verified end to end in CI: the
  dashboard, backend health, session and version APIs through nginx without an
  API key, and a real `/ws/traffic` WebSocket connection.
- The release soak gate is now a **6-hour, all-component run**. It visits every
  one of the 41 shipped routes and probes the version, proxy capture, MITM,
  network, interceptor and active-scanner APIs on every sample. A 72-hour run
  remains an optional extended check. The previous seven-route sample is gone.
- Passive open-redirect checks now compare the redirect against the request
  host, so same-origin canonical redirects are not reported as open redirects.
  Dynamic responses are only called cacheable when an explicit `public` or
  `s-maxage` directive is present; missing `Cache-Control` is no longer treated
  as cache poisoning. Cache-busting static asset URLs are informational, not a
  medium finding.
- Polling is slower and pauses while the window is hidden (Dashboard, sidebar
  badges, findings, metrics, OAST, MITM, Interceptor, target packets, Network,
  AutoScan). The idle CPU target is met in the short sample; polling no longer
  runs at full speed behind a background window.
- Electron runs with hardware acceleration disabled. Tables, forms and charts
  do not need GPU compositing; this removes the GPU process from the idle
  footprint (about 25–60 MiB) and a common crash source on VMs/remote sessions.
- Installers no longer ship the unused `nyx-collaborator` binary; the backend
  is the only packaged executable.
- `/health` reports `pid` and a non-blocking `cpu_percent`; the soak report now
  records backend and Electron CPU alongside RSS and working set.
- Documented the real resource floor in [docs/BENCHMARKS.md](docs/BENCHMARKS.md):
  two processes, ≈670–702 MiB idle total, <0.2% idle CPU in a two-minute
  sample. The 350 MB total target is explicitly **not met**.
- The Attack Path graph now states that its five columns are severity lanes, not attack steps, and that arrows are evidence and may point left. A default **Connected only** view hides isolated findings; **Show all** restores them.
- The Electron E2E target port can be set with `NYX_E2E_TARGET_PORT` to avoid conflict with a running soak on port 8099.

### Fixed

- ZAP JSON imports report how many malformed messages were skipped in the API
  response, the inventory warning list and the Import page instead of dropping
  them silently.
- **AP clients had no working route to the proxy or the internet.** The
  masquerade rule matched every interface except the uplink, so AP traffic
  left the uplink with a private source address that routers drop. TCP 80/443
  was redirected to a port bound to 127.0.0.1, so nothing received it, and
  dnsmasq daemonized before the start check, which could report a failed AP.
  The AP now NATs through the uplink, DNATs to the loopback listener, keeps
  dnsmasq in the foreground, refuses a subnet that overlaps the uplink, and
  rolls back its rules and sysctls when start fails. A Linux network-namespace
  CI test reproduces the path without a WiFi card.
- **WiFi AP teardown only stops Nyx's own processes.** It no longer runs
  `pkill -f hostapd`/`pkill -f dnsmasq`, which could kill unrelated access
  points on the same host. It removes only the AP address and restores the
  previous IP-forwarding value. DNS no longer forwards to itself, hostapd and
  dnsmasq are checked after start, and macOS reports that Internet Sharing
  needs manual setup instead of offering a mode that always fails.
- **Captured XML is parsed with defusedxml.** A malicious target could send an
  entity-expansion body that made the scanner consume CPU and memory; the body
  is now rejected and the request is left unscanned. The regression test uses a
  billion-laughs payload.
- Terminal hand-off content is normalized to LF before signing, so a Windows
  checkout's CRLF script is accepted by bash inside the Docker lab while the
  HMAC still covers exactly the written bytes.
- Auto Exploit recognizes SQLite's `SQLITE_ERROR`/`unrecognized token`
  diagnostics, so a real SQLi response is confirmed instead of falling through
  the indicator list.
- Site Map now keeps the full origin (including a non-default port) for each
  host. Directory discovery prefilled `http://127.0.0.1` instead of
  `http://127.0.0.1:8099`; the E2E found it and the regression test covers it.
- The XSS context check now considers the parameter *name* as a reflection
  point, not only its value, and the matrix recognises a raw executable tag
  whose last characters were truncated or reformatted by the handler.
- Extended XPath checks now run on header, cookie, form and JSON inputs instead
  of probing every non-query sink as a query string.
- Command injection adds Windows `set /a` arithmetic probes, so a handler that
  returns the command result is detected even when `ver`/`where` output is
  filtered.
- Weak-randomness detection replays the remember-me cookie once, so the
  `java.util.Random` diagnostic is seen instead of only the first-visit page.
- Trust-boundary detection tolerates a one-character server-side trim and
  probes both the value and the name of an input.

### Security

- **Decoder fuzzing.** Hypothesis property tests feed arbitrary payloads to the
  DNS, DHCP, DHCPv6, QUIC and SMB decoders, the packet-level ARP/ICMP/ICMPv6/
  STP/IGMP decoders and the PCAP/PCAPNG readers; malformed input must never
  raise an unhandled error. The suite runs in the normal backend test job.

## [2.0.0] - 2026-12-10

Release candidate. The version is final only after the clean-install, benchmark
and soak gates in [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) pass.

### Added

- The command palette derives every sidebar entry and adds the tools that had no keyboard path (new scan, scope, crawler, decoder, API inspector, sequencer, clickbandit, custom checks). Every route now has a description, and the palette listens for the global `nyx:toggle-palette` event.
- Eight configurable global keyboard actions with a Settings editor, conflict validation, reset-to-defaults and roving focus in the sidebar. The palette is reachable from the keyboard on every screen.
- `npm run soak` runs the real Electron shell, samples `/health` and memory, visits all 41 routes and probes the component APIs, and fails on an error boundary or unhealthy response. Nightly CI runs it for 60 minutes; the release gate is a 6-hour all-component run (72 hours is optional).
- The packaging workflow builds Windows and Ubuntu installers, inspects the AppImage/`.deb` payload, writes SHA256 manifests and, on a `v*` tag, creates a **draft** GitHub Release with the installers and checksums. Fresh Windows and Ubuntu runners install the package and smoke-test the installed renderer.
- The AppImage includes a one-time `pkexec` helper that copies only the bundled backend to `/opt/nyx/backend/nyx-backend` and sets `cap_net_raw,cap_net_admin+eip`; Settings shows the status and offers installation. `.deb` packages keep using `linux-setup.sh` because `dpkg` can set capabilities at install time.
- Reproducible Juice Shop, ZAP baseline and OWASP Benchmark harnesses under `benchmarks/`. The OWASP adapter reads each case's real input location, drives the real active-scanner API and writes an honest TPR/FPR/score report that counts unsupported categories as false negatives.
- The sidebar now filters all 37 entries by name, keeps the matching groups expanded, shows a match count and has an explicit empty state. Reports is now a navigation entry, grouped with Triage, Compliance and Metrics under **Reporting**.
- Release installers now ship a per-OS `SHA256SUMS-<OS>.txt` manifest, and `npm run packaging:check` verifies the installer, MSI/DMG/AppImage, update metadata and unpacked backend/frontend resources before upload.

### Changed

- CI no longer runs the full matrix twice for a pull request: pushes are gated to the integration branches, a newer run cancels the previous one, and a Windows job runs the database, migration, evidence and A/B tests where the OS is actually Windows. The demo tour and the Electron E2E now run as separate Windows jobs because they leave different proxy/firewall state.

### Fixed

- The DNS collaborator no longer panics on a truncated packet: it uses the offset returned by the name parser, validates QTYPE/QCLASS and recovers per datagram. A 13-byte regression test and `go vet` run in CI.
- `/api/ws/intercept` and `/api/network/ws/live` now enforce both Origin and the per-boot session token before accepting; a local script without the token can no longer inject WebSocket messages or read live capture metadata.
- The collaborator HTTP listener caps interaction bodies at 1 MiB, sets header/read timeouts and enforces `COLLAB_RATE_LIMIT` per source address, so a LAN host cannot exhaust its memory or storage.
- Clickbandit escapes every label/URL/coordinate in the generated POC, rejects non-HTTP(S) frame URLs, adds a CSP and opens the blob with `noopener,noreferrer`; saved config URLs are validated on update and generation.
- Startup rejects example `SECRET_KEY`/`COLLAB_SECRET` values. `.env.example` now defaults API and proxy to loopback and leaves secrets empty for generation.
- Backup metadata uses the single `2.0.0` version source, omits the cookie jar unless explicitly requested, and redacts authorization/cookie/token headers. `backend/startup.err` is no longer tracked.
- Custom regex checks run in a worker with input/pattern limits and a timeout, so catastrophic backtracking cannot freeze the API event loop.
- Path traversal and LFI probes now start with ten-level payloads and cover both Unix and Windows targets. A packaged or deeply nested working directory sat further below the filesystem root than the previous six-level probes could escape, so real file reads were missed even on vulnerable endpoints. The scanner marks a finding only when the file contents appear for the traversal probe and not for the baseline or the benign control, so safe endpoints stay clean.
- The first WebSocket frames are no longer lost when mitmproxy delivers the upgrade before the request hook. The upgrade itself is captured as the parent request, and frame inserts wait up to two seconds for that parent row instead of silently failing the foreign key.
- The desktop shell now authenticates `POST /api/shutdown` with the boot token, so token-enforcing builds stop the backend gracefully instead of waiting for a timeout and force-killing it. The shell UI also loads through a direct session, so a stale system proxy cannot block the first window, and the exit handler no longer throws on a clean quit.
- Tour route changes are in-app SPA transitions, including Workbench `?tool=` switches; the recordings no longer flash through a blank reload between segments.
- Tour holds are 2–3 seconds, with longer waits only while a real operation is still running.
- Demo recordings are published as H.264 MP4 with a small animated GIF preview, so GitHub and mobile browsers play them instead of downloading an unplayable WebM.
- Browser-originated proxy traffic is now stored as `source=browser` instead of `source=proxy`. The shell injects a per-boot token into the browser partition, the logger validates it and strips it before storage, so the Browser filter is reliable without trusting a spoofable client header.
- Pause capture now stops the manual proxy logger but leaves transparent MITM capture running; resuming a browser tab no longer re-enables capture on every navigation.
- Match & Replace response scopes now rewrite the response body/headers instead of falling through to the request branch.
- The installed desktop shell no longer flashes a PowerShell window after the UAC prompt. Backend and helper subprocesses use hidden Windows process helpers, and the Electron shell launches child processes with `windowsHide: true`.
- Updated the DHCP subnet-mask and secrets-permission tests to patch the new hidden process helpers instead of `subprocess`.
- The collaborator no longer exits when its HTTP, DNS or API port is taken. Each
  listener falls back to the next free port (DNS: 53 → 5353 → 15353), reports
  the port it actually owns, and a failure in one listener keeps the other
  running instead of killing the helper. The desktop shell now also picks free
  collaborator ports before launch.
- Collaborator callbacks now carry the per-boot `X-Nyx-Token` when the webhook is
  loopback. In the packaged app the backend requires that token, so every OOB
  interaction used to be rejected with 403 and never reached the database.
- The OOB/auto-exploit API URL now follows the port the backend actually binds
  (`python main.py` with 8000 busy, or the desktop's chosen port) instead of
  staying on the 8000 default.
- Packaged desktop backend now ships **every** active scanner check. The
  PyInstaller bundle previously included only 4 of ~150 active checks because
  checks are discovered at runtime with `pkgutil`, so packaged active scans and
  auth scans returned no findings. `desktop/nyx-backend.spec` now lists every
  module in `modules.scanner.active.checks` / `modules.scanner.passive.checks`.
- Packaged crawler no longer fails when Playwright's Chromium is not present.
  It tries Playwright's bundled Chromium, then a system Edge/Chrome
  (`channel="msedge"`/`channel="chrome"`), then falls back to plain-HTTP BFS
  instead of marking the job failed. `PLAYWRIGHT_BROWSERS_PATH` can point at a
  bundled browser directory.
- The docked browser now uses the explicit proxy for loopback targets, sends the per-boot `X-Nyx-Token`, enables capture before the first navigation, and shows the `PROXIED` / `DIRECT` badge.
- Browser tabs and Workbench tool state survive switching tools; the other workbench panels stay mounted.
- The browser demo captures a WebM of the real Electron flow and saves it under `docs/assets/demo/`.
- The proxy logger now records local targets on ports other than the proxy listener and no longer drops the proxy's own listener.
- The local Acme demo target now serves its stylesheet correctly, so the recorded browser pages are styled instead of falling back to browser defaults.

### Added

- A screenshot gallery is now linked from the README and documented in `docs/DEMO.md`.
- `CONTRIBUTING.md` now describes the workflow, required checks and commit style.
- Normalized request context for query, form, multipart, JSON, XML, cookie, header and path parameters, plus finding `location`, `param`, `payload`, `confidence`, `evidence_request_id` and `details` fields with an additive Alembic migration.
- Active scan matrix with baseline, benign control, confirmation and scope/RoE/stealth gates for XSS, SQLi, SSTI, LFI and open redirect families; passive findings now carry the same context metadata.
- Shared wordlist catalog (`/api/wordlists` and a reusable picker) with category, source/license, SHA-256, line/duplicate counts, line-numbered preview, compose, dedupe and request estimate; Intruder and Content Discovery use it.
- Crawler canonical URLs, durable checkpoints/resume, SPA/network endpoint inventory, Site Map review with selected-branch scan handoff, and a Resume control.
- Interceptor response editing with status/headers/body, original-vs-edited diff, forward-all/drop-all and a matched-rule reason; Match & Replace preview before saving and a before/after rule trace.
- Added the real browser demo recording (`browser-demo.webm`) and asserted `source=browser`; the demo now fails instead of silently accepting the old proxy tag.
- Added the real browser demo (`npm run demo:browser`): it starts a local target, launches the source Electron shell in token mode, verifies that the browser request is captured into unified history, and checks that the webview survives a History → Browser tool switch.
- Added draw.io diagram sources and rendered SVG/PNG under `docs/diagrams/`, with `docs/DIAGRAMS.md`, `docs/DEMO.md` and the next-phase plan `docs/NEXT_PHASES.md`.
- A unified workbench history now stores proxy, Repeater, Intruder, Scanner and
  browser traffic as the same record type, with source, parent record, raw
  HTTP, timing, redirect chain and TLS details. Repeater and Intruder results
  can be replayed or sent to another tool without rebuilding the request.
- Repeater supports per-tab HTTP/1.1–HTTP/2 selection, redirect policy, cookie
  jar, proxy override, timeout, client certificates and TLS impersonation, plus
  response diff against the previous send, tab duplication, `Content-Length`
  repair, `.http` export and copy as curl.
- Intruder attacks accept per-job transport and pacing options, pause/resume and
  early stop on a grep match; results can be replayed in Repeater or exported as
  CSV/JSON.
- The shell has a single workbench navigation, pinned/recent workspace tabs and
  a `Ctrl/Cmd+K` command palette for routes and workbench tools.
- The desktop browser is available as a docked, proxy-aware `<webview>` that
  shares the standalone browser partition and applies the current capture and
  TLS-MITM state.
- Optional stealth transport through `curl_cffi` with browser TLS impersonation,
  installable from `backend/requirements-stealth.txt`. Release builds now include
  it by default (`install_deps.py`, PyInstaller, Docker, release CI).
- The docked browser now keeps up to 8 tabs with independent URL/loading state,
  captures the page DOM and a screenshot, and sends the current URL to
  Workbench history with the `Browser` source.
- Repeater and Intruder embed the OAST collaborator panel: generate a token,
  copy an HTTP/DNS/SSRF/JNDI payload, insert it at the cursor, and watch
  interactions without leaving the tool.
- Intruder attacks resume after a backend restart. Completed payloads are
  skipped, the DB cursor is rebuilt when the in-memory event is gone, and jobs
  left `running` at boot return to `paused`.
- Active scans now go through a persistent queue with per-check progress,
  cancellation, restart recovery and bounded stored results. Findings are
  deduplicated by module/CWE/parameter/URL across scans.
- Workbench history is virtualized and supports 100/250/500 rows per page, so a
  100k-row session renders only the visible window.
- Stealth profiles now send `Sec-CH-UA`, `Sec-CH-UA-Mobile` and
  `Sec-CH-UA-Platform` consistent with the chosen Chromium UA (Firefox profiles
  send none). `POST /api/stealth/preview` and a Settings preview button show the
  exact headers the profile adds without touching explicit operator headers.
- The release workflow captures Playwright screenshots of history, Repeater and
  the stealth preview on every `v*` tag and attaches them to the release.

### Changed

- The startup onboarding and dashboard tutorial are removed; the dashboard is the entry point.
- Workspace tabs now show human labels (for example `WebSocket Messages`) instead of raw routes such as `/ws-messages`.
- `Request` records gained additive fields for query/scheme/port, source and
  parent link, raw HTTP, timing, redirect chain, cookies and TLS metadata;
  migrations run automatically on existing SQLite databases.
- Legacy cleanup: the `/api/requests` router and the standalone `/proxy`,
  `/repeater`, `/fuzzer` and `/scanner/active` frontend routes are gone. HAR and
  sitemap export live under `/api/workbench`, and every in-app link points at
  `/workbench?tool=...`.
- `backend/scripts/install_deps.py` installs `curl_cffi` by default; pass
  `--without-stealth` for a minimal httpx-only install. The PyInstaller spec,
  Docker image and release CI all carry the optional backend.
- CI now runs on **every branch** (`push.branches=['**']`) and on pull
  requests to any target branch, so a PR can't skip the full backend/frontend/
  desktop gates just because the base is `dev-web`, `dev-network`, a feature
  branch, or a release branch.

### Security

- Frontend production dependencies are patched to **0 known vulnerabilities**:
  `axios`, `follow-redirects`, `react-router`, `react-router-dom`. React Router
  upgraded to v7 (no API break in tests/build).
- Desktop production `js-yaml` patched; `electron-updater` tree has **0 known
  vulnerabilities** on `npm audit --omit=dev`.
- **Tornado upgraded to `6.6.1`**, patching CVE-2026-116577, CVE-2026-115927,
  CVE-2026-116578, CVE-2026-126347. `backend/scripts/install_deps.py` installs
  it with `--no-deps` and reconciles `mitmproxy 12.3.1`'s stale
  `tornado<=6.5.10` installed-metadata upper bound (code is not modified); CI
  and release use it; `pip check` and `pip-audit` are green.

### Added

- **Site Map** (`/sitemap`): every host and path captured in the current
  session, aggregated with methods, status codes and hit counts, with a text
  filter and copy-to-clipboard — the target tree Burp users expect.
- Embedded browser: find-in-page (`Ctrl+F`), zoom (`Ctrl +/-/0`), page
  favicon, explicit HTTPS/HTTP indicator and a dedicated DevTools button.
- Passive scanner counters (`GET /api/findings/passive/stats`): responses
  analysed, duplicate responses skipped, checks run/failed, findings emitted,
  shown live in the Passive Findings header.
- Passive Findings now shows a loading state and a retryable error banner
  instead of an empty list when the backend is slow or unreachable.
- MITM status now reports the proxy engine lifecycle (`starting`, `running`,
  `stopping`, `error`), the measured startup time and the last startup error.
- `GET /api/version` returns the release version (`name`, `version`) for
  CI/E2E version checks; previously only `/health`, `/healthz`, `/metrics`.
- **Scan stealth profiles** (`off`, `balanced`, `paranoid`): per-host pacing
  with jitter, browser-like headers when the caller did not set them, and
  adaptive backoff on 403/429/503. Active scans, fuzzing, content discovery,
  automation and the CLI use it; Repeater and the proxy never alter the
  operator's request. `GET/PUT /api/stealth` and a Settings panel expose the
  profile and live counters.
- `docs/MITM_BEYOND_LAN.md`: technical analysis of the 4 ways to extend MITM
  beyond LAN (remote sensor, WireGuard/Nyx-as-server, upstream router, cloud
  relay), prerequisites, no-extra-device/free clarity, and scope/RoE.

### Changed

- **Python 3.15 is now the primary runtime** (3.12–3.15 supported). mitmproxy
  was upgraded to 12.3.1, which supports 3.15 and uses the standard-library
  Zstandard module on 3.14+, removing the Microsoft C++ Build Tools
  requirement from clean installs. WeasyPrint moved to 70.0.
- CI runs the full backend suite on 3.15, verifies installs on 3.12 and 3.14,
  and keeps the fresh Windows install job on 3.15. The Docker image is 3.15.
- Passive scanning skips byte-identical repeated responses and bounds its
  dedup caches, so long engagements no longer grow memory without limit.
- The embedded browser was rebuilt: less animation work per navigation,
  clearer per-error guidance, and a working abort/error split so cancelled
  navigations never cover a loaded page.
- Route-level error screens now show a readable message, a collapsible stack
  and a reload action instead of a bare exception string.
- Crawler jobs follow the proxy port the engine actually bound instead of a
  hardcoded 8080, so a crawl no longer hangs when the proxy moved.
- Every response now carries `X-Frame-Options`, `X-Content-Type-Options` and a
  `frame-ancestors` CSP header. The document's meta CSP keeps only directives
  browsers honor there, removing a console error.

### Fixed

- A clean source install on Windows failed with `ResolutionImpossible`
  (pydivert bound wider than mitmproxy's) and on 3.13+ tried to compile
  `zstandard` from source.
- The embedded browser reported `ERR_ABORTED` navigation cancellations as
  page failures and could leave the error overlay above a working page.
- PDF report export on Windows without GTK/Pango escaped as an opaque 500;
  it now returns a 400 that names the missing native libraries.
- Pages crashed when `localStorage` was unavailable (sandboxed renderer, test
  runner); tutorial/onboarding flags now degrade to "not set" instead.
- Settings no longer silently swallows load failures; it shows a readable
  error instead of a `catch(() => {})`.
- Python 3.15 compatibility: `asyncio.iscoroutinefunction` →
  `inspect.iscoroutinefunction`, and no reliance on `sqlite3`'s removed default
  datetime adapter.
- Test isolation: CLI tests no longer run real Alembic migrations on the shared
  hermetic test DB; `pytest-asyncio` fixture loop scope is explicit.
- The Windows release build failed in PyInstaller Analysis on Python 3.15
  (`distutils`/`wheel` alias conflicts) and, once built, the packaged backend
  stopped at startup because `unittest` was excluded (`pyparsing` imports it).
  The spec now keeps those modules, and the packaged backend starts and serves
  the API.

### Removed

- `backend/constraints-py310.txt`, the era-pinned 3.10 constraint file. It is
  incompatible with mitmproxy 12 and no longer referenced by the docs or CI.
