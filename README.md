<p align="center">
  <img src="desktop/icon.png" alt="Nyx Logo" width="120" />
</p>

<h1 align="center">Nyx</h1>
<p align="center">
  <strong>Next-Generation Web Security Testing Suite</strong>
</p>

<p align="center">
  <a href="#install--run">Install</a> •
  <a href="#features">Features</a> •
  <a href="#documentation">Documentation</a> •
  <a href="#environment">Environment</a> •
  <a href="SECURITY.md">Security</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.12%E2%80%933.15-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.12-3.15" />
  <img src="https://img.shields.io/badge/react-18-61dafb?style=flat-square&logo=react&logoColor=white" alt="React 18" />
  <img src="https://img.shields.io/badge/electron-43-47848f?style=flat-square&logo=electron&logoColor=white" alt="Electron 43" />
  <img src="https://img.shields.io/badge/Go-1.22-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go 1.22" />
  <img src="https://img.shields.io/badge/C++17-00599C?style=flat-square&logo=cplusplus&logoColor=white" alt="C++17" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT License" />
  <img src="https://img.shields.io/badge/platform-windows%20%7C%20macos%20%7C%20linux-brightgreen?style=flat-square" alt="Cross-platform" />
</p>

---

**Nyx** is a next-generation, **local-first web security testing suite**: an intercepting proxy with LAN MITM, passive + active scanning, fuzzing, repeater, crawler, self-hosted OAST, and professional reporting — shipped as an **Electron desktop app** (no Python required), a **Docker stack**, or a **source checkout**.

Nyx 2.0.0 · Python 3.12–3.15 (3.15 primary) · React 18 + Vite · Electron 43 · FastAPI + mitmproxy · SQLite/PostgreSQL · embedded OAST collaborator.

> **Production-readiness status.** The 2.0.0 builds are **unsigned** and this
> branch is a release candidate. Windows/Ubuntu clean-install jobs and the
> **6-hour all-component soak** are release gates, not completed claims; see
> [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md). The production-ready
> scope covers every shipped component **except the WiFi AP join path**, which
> is lab-ready and not field-proven. Nyx is an evidence-first, local-first
> workbench, **not a Burp feature-parity clone**.

---

## Install & run

### Desktop (recommended)

Download the installer from [Releases](https://github.com/Terminalkid09/Nyx/releases). Windows NSIS/MSI, macOS DMG, Linux AppImage/deb. No Python required. The builds are unsigned: verify the SHA256 before running; Windows may show SmartScreen.

The packaged desktop uses token auth. **The Windows app needs UAC** (`requireAdministrator`). On Linux, regular proxy capture works out of the box. Transparent/LAN capture needs either the `.deb` plus `desktop/scripts/linux-setup.sh`, or the AppImage's one-time polkit helper (Settings → Linux capture), which installs a root-owned copy of the backend in `/opt/nyx`. See [docs/PACKAGING.md](docs/PACKAGING.md).

### Source

```bash
# backend (repo root; activate .venv first)
python -m venv .venv
python backend/scripts/install_deps.py
cd backend && python -m uvicorn main:app --host 127.0.0.1 --port 8000

# frontend
cd ../frontend && npm ci && npm run dev   # http://127.0.0.1:5173, proxies API to :8000

# desktop source
cd ../desktop && npm ci && npm start
```

Proxy: `127.0.0.1:8080`. **The proxy binds loopback by default.** Set `PROXY_HOST=0.0.0.0` only when you deliberately want LAN devices to reach it, and never expose it to untrusted networks.

### Quality gates

```bash
cd backend && python -m pytest -q && python -m compileall backend/ -q
cd frontend && npm ci && npx tsc --noEmit && npx eslint src --ext .ts,.tsx --max-warnings 10000 && npm test && npm run build
cd desktop && npm ci && node e2e/run.mjs   # real Electron + backend + proxy + local target
cd desktop && NYX_SOAK_MINUTES=15 npm run soak  # real shell, health/memory samples
cd desktop && npm run packaging:check      # after a dist build
cd desktop && npm run demo:quick           # ~1 minute: raw WebM + screenshots
cd desktop && npm run demo:tour            # ~3-minute full tour
node benchmarks/run-juice-shop.mjs         # real Juice Shop scan; see benchmarks/README.md
```

CI runs on **every branch** and PR. [docs/CI.md](docs/CI.md).

---

## Demos

![Workbench history](docs/assets/demo/tour/01-history.png)

[![Animated preview of the Nyx quick tour](docs/assets/demo/nyx-quick.gif)](docs/assets/demo/nyx-quick.mp4)

[▶ Quick tour — 36s MP4](docs/assets/demo/nyx-quick.mp4) · [▶ Full tour — 2m24 MP4](docs/assets/demo/nyx-tour.mp4) · [all tour screenshots](docs/DEMO.md#screenshot-gallery) · [diagram sources and rendered diagrams](docs/DIAGRAMS.md)

Both tours run the real Electron shell, backend and proxy. The quick cut shows capture, Repeater and testfire.net; the full tour adds Intruder, HTTP/WebSocket interception, Match & Replace, SQLi/XSS, Triage, Verifier, Auto Exploit, A/B, Import API, MITM, Network and RoE. The videos are H.264 MP4 so browsers and mobile devices can play them; GitHub shows the animated GIF inline, and the MP4 links open the full recording. The older deterministic/browser-only demos and the installed CDP smoke remain in [docs/DEMO.md](docs/DEMO.md).

---

## Features

- **Workbench**: one history for proxy/Repeater/Intruder/Scanner/Browser traffic, reliable `source=browser` tagging, one shared **Send to** menu that carries method/URL/headers/body and request/session IDs into Repeater, Scanner, Intruder, Verifier, A/B Test and Sequencer, Repeater tabs, Intruder resume, a persistent scan queue, virtualized history, docked browser with DOM/screenshot capture.
- **Traffic**: intercepting proxy, HTTPS, WebSockets, Site Map, HAR, PCAP, LAN capture, activity monitor.
- **MITM**: regular/transparent, ARP/DHCP/NDP/DNS spoofing, CA portal, QUIC blocking, WiFi AP, WinDivert. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). **Remote interception** (beyond the LAN) adds signed network RoE/scope-gated WireGuard (Linux) and OpenWrt router adapters with an authenticated API and UI page; lab/emulator verified only. [docs/REMOTE_INTERCEPTION_RUNBOOK.md](docs/REMOTE_INTERCEPTION_RUNBOOK.md).
- **Scanning**: 211 passive, 141 active checks, normalized query/form/JSON/XML/multipart/GraphQL/cookie/header/path context, baseline/control confirmation, source-assisted hash/crypto rules, reflected path-traversal confirmation, shared wordlist catalog, crawler resume + Site Map handoff, scope/RoE, stealth, CVSS, dedupe. [docs/MODULES.md](docs/MODULES.md).
- **Burp-style control**: interceptor queue with request/response editing, diff, forward-all/drop-all, TTL; Match & Replace preview, trace and response rewrite.
- **Tools**: Repeater, Fuzzer, Interceptor, Match&Replace, Sequencer, Comparer, Decoder, API inspector, session handling, A/B, auth tester.
- **Automation**: scheduled scans, webhooks, auto-report, auto-exploit, recommendations, scan policies/templates, OAST collaborator.
- **Reporting**: JSON/HTML/Markdown, OWASP/PCI-DSS/GDPR/NIS2/ISO, triage, evidence.
- **Hardening**: Host/Origin validation, `X-Nyx-Token`, `X-API-Key`, rate limits, audit, optional SQLCipher. [docs/SECURITY.md](docs/SECURITY.md).

---

## Documentation

| Doc | Use |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | system, request flow, scanner internals |
| [docs/DEMO.md](docs/DEMO.md) | quick/full tours, screenshots, real E2E and installer smoke |
| [docs/DIAGRAMS.md](docs/DIAGRAMS.md) | draw.io sources, rendered diagrams and editing |
| [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md) | production-readiness gates, clean-install/soak/benchmark, go/no-go |
| [docs/UX_AUDIT.md](docs/UX_AUDIT.md) | heuristic audit, five core tasks, open UX findings |
| [docs/ROUTES.md](docs/ROUTES.md) | every sidebar route and workbench tool, one line each |
| [benchmarks/README.md](benchmarks/README.md) | Juice Shop, ZAP baseline/full and the scored OWASP Benchmark adapter |
| [docs/NEXT_PHASES.md](docs/NEXT_PHASES.md) | delivered depth, acceptance checklist and remaining limits |
| [docs/WORKBENCH_ROADMAP.md](docs/WORKBENCH_ROADMAP.md) | workbench scope, delivered passes, next depth |
| [docs/MODULES.md](docs/MODULES.md) | generated complete module/check index |
| [docs/TESTING.md](docs/TESTING.md) | Track 1/2/3, test targets |
| [docs/TESTING_MITM.md](docs/TESTING_MITM.md) | MITM simulation + CA on/off |
| [docs/MITM_BEYOND_LAN.md](docs/MITM_BEYOND_LAN.md) | beyond-LAN strategies, design status and scope/RoE gates |
| [docs/REMOTE_INTERCEPTION_RUNBOOK.md](docs/REMOTE_INTERCEPTION_RUNBOOK.md) | operator flow, API reference, error mapping and lab checklist |
| [docs/WIFI_AP_JOIN.md](docs/WIFI_AP_JOIN.md) | WiFi AP join: SSID clone, captive portal, limits, security |
| [docs/SECURITY.md](docs/SECURITY.md) | security posture + Tornado + production/dev-only |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | tools run + fixes + Bandit triage |
| [docs/PACKAGING.md](docs/PACKAGING.md) | PyInstaller/Electron packaging |
| [docs/CI.md](docs/CI.md) | CI triggers + gates |
| [docs/threat-model.md](docs/threat-model.md) | threat model |
| [docs/NYX_USER_GUIDE.md](docs/NYX_USER_GUIDE.md) | per-tab guide |
| [docs/NYX_TEST_MATRIX.md](docs/NYX_TEST_MATRIX.md) | API coverage matrix |
| [docs/FEATURES.md](docs/FEATURES.md) | every feature, how it works, and its limits |
| [CONTRIBUTING.md](CONTRIBUTING.md) | how to contribute |
| [CHANGELOG.md](CHANGELOG.md) | user-visible changes |

---

## Environment

`DATABASE_URL`, `NYX_HOME`, `PROXY_HOST`, `PROXY_PORT`, `API_HOST`, `API_PORT`, `MAX_BODY_SIZE_BYTES`, `NYX_SQLCIPHER_KEY`, `API_REQUIRE_SESSION_TOKEN`, `PLAYWRIGHT_BROWSERS_PATH`, `NYX_FRONTEND_DIST`. Full table in `docs/FEATURES.md#14-environment-variables`. `API_HOST=127.0.0.1`; `PROXY_HOST=127.0.0.1` recommended.

MIT.
