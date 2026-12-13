# Screenshots from the real E2E run

These are not mockups. They were captured by `desktop/e2e/run.mjs` on
**13 December 2026** against the synthetic target in
`desktop/demo/target_server.py`, with the real Electron shell, backend and
proxy.

| File | What it shows |
|---|---|
| `site-map.png` | Captured target tree: one host, six paths, methods, status codes and hit counts. |
| `site-map-discovery.png` | A real `content_discovery.txt` run: 79 requests, **3 paths found** (`login`, `.env`, `robots.txt`). |
| `attack-path.png` | Stored findings rendered as a graph: **115 findings, 185 connections**, columns by severity. The visible slice is capped to the 100 highest-severity nodes. |

The data is intentionally from a deliberately vulnerable local test target.
`127.0.0.1` in these images is the fixture, not a customer engagement. The
Attack Path screen is a correlation view: an edge means two findings share an
exchange or an exposure precedes a finding, not that the chain was exploited.

The same run asserts the UI, not only the screenshot:

- Site Map shows the `N paths · N hits` header and the discovery result count.
- Attack Path exposes `svg[aria-label="Attack path graph"]` with at least two
  nodes; the run recorded 100 nodes and 142 rendered edges, and the selected
  node opens its evidence panel.
