# Architecture diagrams

Three diagrams explain Nyx at different zoom levels. The `.drawio` file is the
editable source; the `.svg` and `.png` files next to it are generated artifacts
for GitHub and slides. Do not edit the SVG/PNG by hand: change the `.drawio`,
re-export, and commit all three.

| Diagram | Question it answers | Source |
|---|---|---|
| System architecture | Which processes exist, how the Electron shell talks to the backend, where traffic and data live | [`diagrams/system-architecture.drawio`](diagrams/system-architecture.drawio) |
| Request lifecycle | How one HTTP request is captured or replayed, and how it becomes a history row | [`diagrams/request-lifecycle.drawio`](diagrams/request-lifecycle.drawio) |
| Scan pipeline | Where the current scan foundation ends and where wordlists, the next passive/active depth, and the interceptor fit | [`diagrams/scan-pipeline.drawio`](diagrams/scan-pipeline.drawio) |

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

## 3. Scan pipeline and next depth

![Scan pipeline](diagrams/scan-pipeline.png)

This is the only diagram that mixes current code with proposed work. The
legend at the bottom is deliberate:

- **Solid blue/amber** = the current foundation: normalizer, passive checks,
  persistent `ScanQueue`, `HttpExecutor`, target.
- **Teal** = the wordlist catalog work planned in
  [`NEXT_PHASES.md`](NEXT_PHASES.md) (shared metadata, preview, dedupe).
- **Pink** = interceptor / Match & Replace depth: a paused queue with edit,
  forward, drop, TTL and an auditable rule trace.

The "More fields per finding" box is the main gap: the scan result currently
stores module, CWE, title, evidence text and CVSS, but not a first-class
`parameter` / `location` / `confidence`. The plan adds those before adding more
checks; otherwise a bigger check count produces more duplicate findings, not
better findings.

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

Repeat for `request-lifecycle` and `scan-pipeline`. The PNG is exported at 2x
so it stays readable when GitHub scales it; the SVG is the version to use in
slides or the docs site.

Keep the diagrams true to the code:

- If a process boundary, port, token gate, event name or storage path changes,
  update the system diagram in the same PR.
- If a new tool becomes part of the send-to path, update the lifecycle diagram.
- If a proposed component ships (or is dropped), move it out of the teal/pink
  "next" areas; do not leave a diagram claiming a feature exists when it does
  not.
