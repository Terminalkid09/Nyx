# Route index

Every entry in the sidebar and the command palette has one factual description.
This page mirrors `frontend/src/components/Layout/navigation.ts`; update both in
the same change.

| Group | Route | Purpose |
|---|---|---|
| General | `/dashboard` | Posture, active scans and recent evidence |
| General | `/workbench` | Shared history for proxy, Repeater, Intruder and browser traffic |
| General | `/recommendations` | Next actions derived from confirmed findings |
| General | `/projects` | Group engagements, targets and evidence |
| General | `/organizer` | Notes and finding organisation |
| Traffic | `/sitemap` | Discovered endpoints and application structure |
| Traffic | `/network` | Hosts, ports and LAN observations |
| Traffic | `/mitm` | Transparent capture, spoofing and certificate delivery |
| Traffic | `/remote-interception` | Authorized beyond-the-LAN interception with WireGuard or OpenWrt |
| Traffic | `/interceptor` | Pause, edit, forward or drop HTTP and WebSocket messages |
| Traffic | `/match-replace` | Rewrite requests and responses with preview and trace |
| Traffic | `/websocket` | WebSocket connection history |
| Scanning | `/scanner` | Passive and active findings with evidence |
| Scanning | `/content-discovery` | Find hidden paths, files and directories |
| Scanning | `/automation` | Scheduled scans, alerts and recurring jobs |
| Scanning | `/live-audit` | Continuous checks against an authorised target |
| Scanning | `/scan-jobs` | Queue, progress and results of scan pipelines |
| Advanced | `/comparer` | Diff two requests or responses |
| Advanced | `/auto-exploit` | Turn a confirmed finding into a controlled proof |
| Advanced | `/verifier` | Differentially re-test a suspected vulnerability |
| Advanced | `/ab-test` | Compare behaviour across identities and sessions |
| Advanced | `/import` | Import OpenAPI, Postman or HAR into a session |
| Advanced | `/attack-path` | Connect findings into an exploitation path |
| Advanced | `/ws-messages` | Inspect individual WebSocket frames |
| Advanced | `/auth-scan` | Test authentication and authorisation boundaries |
| Advanced | `/scan-policies` | Reusable rules for scan depth and checks |
| Advanced | `/automations` | Webhooks and triggered workflows |
| Advanced | `/inspector` | Inspect a captured request or response in detail |
| Advanced | `/search` | Search across captured traffic and findings |
| Reporting | `/reporter` | Generate HTML, JSON and compliance reports |
| Reporting | `/triage` | Prioritise and annotate findings |
| Reporting | `/compliance` | Map evidence to OWASP, PCI-DSS, GDPR and NIS2 |
| Reporting | `/metrics` | Coverage and finding trends |
| Settings | `/proxy-config` | Upstream proxy and capture routing |
| Settings | `/settings` | Proxy, stealth and keyboard preferences |
| Settings | `/auth` | Authentication test cases and session handling |
| Settings | `/session` | Session tokens, cookies and re-authentication |
| Settings | `/roe` | Rules of engagement, scope and authorisation |

## Workbench tools

| Route | Purpose |
|---|---|
| `/workbench?tool=history` | All proxy and active-tool records |
| `/workbench?tool=traffic` | Live traffic and intercept |
| `/workbench?tool=repeater` | Edit and resend a request |
| `/workbench?tool=intruder` | Payload positions and attacks |
| `/workbench?tool=scanner` | Active checks and evidence |
| `/workbench?tool=browser` | Docked proxy-aware browser |

## Actions outside the sidebar

| Route | Purpose |
|---|---|
| `/scan/new` | Pipeline builder |
| `/scope` | Include and exclude rules |
| `/crawler` | Crawl and resume a target |
| `/decoder` | Encode and decode payloads |
| `/api-inspector` | Inspect captured API calls |
| `/sequencer` | Token and session analysis |
| `/clickbandit` | Clickjacking proof of concept |
| `/scanner/custom` | Scanner check editor |
