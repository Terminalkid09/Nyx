# Architecture diagrams

Four diagrams explain Nyx at different zoom levels. The three **principal**
diagrams are the system architecture, the request lifecycle and the MITM
operation; the scan pipeline is kept as a supplementary diagram because it
documents the scanner's internal contract rather than a separate runtime path.

The `.drawio` file is the editable source; the `.svg` and `.png` files next to
it are generated artifacts for GitHub and slides. Do not edit the SVG/PNG by
hand: change the `.drawio`, re-export, and commit all three formats.

The AP join path has a closer view in [`WIFI_AP_JOIN.md`](WIFI_AP_JOIN.md):
that document contains a flow diagram and a sequence diagram for the SSID
clone, the DHCP lease, the captive portal and the DNAT to the proxy.

| Diagram | Question it answers | Source |
|---|---|---|
| System architecture | Which processes exist, how the Electron shell talks to the backend, where traffic and data live | [`diagrams/system-architecture.drawio`](diagrams/system-architecture.drawio) |
| Request lifecycle | How one HTTP request is captured or replayed, and how it becomes a history row | [`diagrams/request-lifecycle.drawio`](diagrams/request-lifecycle.drawio) |
| MITM operation | How a target's traffic is redirected, decrypted, captured and controlled without the target noticing a broken network | [`diagrams/mitm-flow.drawio`](diagrams/mitm-flow.drawio) |
| Scan pipeline (supplementary) | Normalized request context, passive/active confirmation, shared wordlists, crawler handoff and the interceptor rule queue | [`diagrams/scan-pipeline.drawio`](diagrams/scan-pipeline.drawio) |

## 1. System architecture

![Nyx system architecture](diagrams/system-architecture.png)

Read this as a **logical** diagram, not a deployment diagram.

- The blue box is the trusted desktop boundary. The React renderer has no
  Node.js access; `preload.js` exposes a narrow proxy/capture bridge. Packaged
  API calls require the per-boot `X-Nyx-Token` from `NYX_HOME/session.token`.
- The violet box is the FastAPI child process. The proxy engine, EventBus,
  storage, executor, websocket manager, scan queue and scanner share one
  process. They communicate through the event bus and the shared `Request`
  model, not through separate services.
- The yellow box is local data. SQLite is the default; PostgreSQL is supported
  through `DATABASE_URL`. Evidence files and certificates live under `NYX_HOME`.
- The red box is outside Nyx's trust boundary: the target, OAST callbacks, and
  the Nyx CA that the browser partition trusts.

The diagram intentionally omits individual scanner checks and every REST
route. Those would turn it into a file tree. The request/scan diagrams cover
the parts that matter for behavior.

## 2. Request lifecycle

![Request lifecycle](diagrams/request-lifecycle.png)

The point of this diagram is that **there is one request model, with two entry
paths**:

1. **Capture path.** The docked browser and LAN clients use the explicit proxy.
   `LoggerAddon` turns a mitmproxy flow into a `request.captured` /
   `response.received` event. `EventBus` fans the event out to persistence and
   live subscribers. The database is the same history the UI reads.
2. **Manual / active path.** A history row is sent to Repeater, Intruder,
   Scanner or Browser. The editor produces a `RequestSpec`; scope, RoE and
   stealth decide whether it may leave; `HttpExecutor` sends it; the result is
   saved as a new `Request` with `source` and `parent_id`. That is why
   "send to..." preserves the chain instead of creating an unrelated row.

The browser path has two additional details that are easy to miss:

- The docked browser must use the proxy for `127.0.0.1` / localhost targets.
  Chromium's default bypass for loopback would make local targets invisible, so
  the shell sets `proxyBypassRules: '<-loopback>'`.
- The shell calls the capture endpoint with the session token **before** the
  first navigation. The renderer also shows a `PROXIED` / `DIRECT` badge so the
  operator can see which path was actually used.

## 3. MITM operation

![MITM operation](diagrams/mitm-flow.png)

This is deliberately **not** another scanner diagram. MITM has a different
failure model: the scanner can return an error, while a broken MITM takes the
target's network down. The diagram therefore follows one frame across four
boundaries:

1. **Target device.** Browser or mobile app, the CA portal on port 18081, and
   QUIC on UDP/443. The certificate is the trust anchor: without it TLS stays
   tunnelled and only plain HTTP is readable.
2. **Traffic redirection.** ARP spoofing (including reactive sniff-and-reply),
   DHCP/NDP/RA, WiFi AP mode and the WinDivert/iptables redirect. AP mode adds
   NAT and DNATs TCP 80/443 from the AP interface to the transparent listener
   on 127.0.0.1 (`route_localnet`); it does not expose the regular proxy on
   the LAN. It can clone an SSID the target already saved, and a captive portal
   on the AP gateway answers the OS probe names so the CA page opens by itself;
   only the gateway's port 80 is exempt from the DNAT. UDP/443 is rejected so
   browsers fall back to TCP/TLS. The complete AP path is in
   [`WIFI_AP_JOIN.md`](WIFI_AP_JOIN.md). IP forwarding
   and the firewall are a fail-closed probe, and every change is rolled back on
   stop so the target recovers in seconds.
3. **Transparent listener.** SNI/CONNECT, the TLS gate (decrypt only when the CA
   is trusted; pinned and ignored hosts bypass), HTTP/1.1, HTTP/2, WebSocket and
   the QUIC block. HTTP/3 payloads are not decrypted: dropping UDP/443 forces
   the browser back to TCP/TLS, which Nyx can intercept; when QUIC is allowed,
   passive capture shows Initial metadata (SNI/ALPN/TLS/HTTP/3) — see
   [`QUIC_VISIBILITY.md`](QUIC_VISIBILITY.md).
4. **Capture and control.** `LoggerAddon` marks browser provenance, redacts
   secrets and caps bodies; the EventBus feeds the interceptor (HTTP and
   WebSocket), Match & Replace (persistent bounded trace) and storage.

The bottom strip makes the safety rails explicit: the Network page observes
packets without decrypting TLS, and QUIC Initial packets are decrypted only to
read SNI/ALPN/TLS/HTTP/3 metadata (application data stays encrypted), the CA
portal is exempt from the API token, and pausing capture stops only the
manual/browser proxy, not transparent MITM target traffic.

## 4. Scan pipeline and operator control (supplementary)

![Scan pipeline](diagrams/scan-pipeline.png)

This diagram is the whole burp-style loop as it exists today:

- **Blue** = the single normalized `RequestContext`: query, form, multipart,
  JSON, XML, cookie, header and path parameters. Passive and active checks read
  this instead of each parsing the request their own way.
- **Solid amber** = the persistent `ScanQueue`, baseline/control/confirmation
  matrix, `HttpExecutor`, scope/RoE/stealth gate and target.
- **Teal** = the shared wordlist catalog: bundled + custom lists, categories,
  preview with line numbers, source/license, SHA-256, dedupe and request
  estimate. The same catalog feeds Intruder, Content Discovery and Scanner.
- **Pink** = the interceptor queue and Match & Replace: request/response edit,
  forward, forward-all, drop-all, TTL, rule preview and an auditable trace.

The finding boxes show the fields added to make the new depth useful:
`location`, `param`, `payload`, `confidence`, `evidence_request_id` and
`details`. Without them, a larger check matrix produces duplicate-looking
findings instead of evidence an operator can act on.

## 5. Attack Path graph (data view, not a sequence)

`/attack-path` is not a fifth runtime diagram. It is a data view over stored
findings, so there is no `.drawio` source for it. Read it with these rules:

| Visual | Meaning |
|---|---|
| Five columns INFO → LOW → MEDIUM → HIGH → CRITICAL | Severity lane. The x axis is severity, not time. |
| Purple arrow | Two findings share one HTTP exchange. |
| Amber arrow | A lower-severity exposure precedes a severe finding on the same host. |
| Arrow pointing left | Valid: the target is less severe. It is evidence, not a step backwards. |
| **Connected only** | Default; hides findings with no edge. |
| **Show all** | Includes isolated findings for a full-session audit. |

The UI draws at most 100 visible nodes while the API can return up to 500;
the counters show the shown/total split. An edge is a stored correlation, not
proof of exploitation, and the view is not a kill chain.

## Editing and exporting

Open the `.drawio` in [draw.io desktop](https://www.drawio.com/) or the web app.
On Windows the CLI export used for this repository is:

```bash
"/c/Program Files/draw.io/draw.io.exe" --export --format svg \
  --output docs/diagrams/system-architecture.svg \
  docs/diagrams/system-architecture.drawio

"/c/Program Files/draw.io/draw.io.exe" --export --format png --scale 2 \
  --output docs/diagrams/system-architecture.png \
  docs/diagrams/system-architecture.drawio
```

Repeat for `request-lifecycle`, `mitm-flow` and `scan-pipeline`. The PNG is exported at 2x
so it stays readable when GitHub scales it; the SVG is the version to use in
slides or the docs site.

## Where the diagrams are published

The PNGs are embedded directly in this document; the same images are linked
from the [README](../README.md). The `.drawio` files are the editable source,
and the `.svg` files are committed for slides and the docs site. They are part
of the repository, not external attachments: a docs build does not need
draw.io or network access to render them.

## What the diagrams do not enumerate

The diagrams describe process boundaries and data flow, not the scanner's check
catalogue. Individual check families, the source-assisted hash/crypto path and
the weak-random/trust-boundary/path-traversal checks are intentionally absent:
checks change more often than the runtime path, and drawing them would make the
diagram stale after every payload. The authoritative inventory is the generated
[MODULES.md](MODULES.md); measured category coverage is in
[benchmarks/README.md](../benchmarks/README.md). Adding a check does not require
a diagram change; changing a process, port, token gate, event name or storage
path does.

Keep the diagrams true to the code:

- If a process boundary, port, token gate, event name or storage path changes,
  update the system diagram in the same PR.
- If a new tool becomes part of the send-to path, update the lifecycle diagram.
- If a proposed component ships (or is dropped), update the diagram instead of
  leaving one that claims a feature exists when it does not.
- If MITM plumbing, CA trust, QUIC handling or the transparent/regular proxy
  modes change, update `mitm-flow` in the same change.
