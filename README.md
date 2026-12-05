# Nyx

Next-generation **local-first web security testing suite**: intercepting proxy/MITM, passive + active scanning, fuzzing, repeater, crawler, OAST, reporting, Electron desktop.

Nyx 2.0.0 · Python 3.12–3.15 (3.15 primary) · React 18 + Vite · Electron 43 · FastAPI + mitmproxy · SQLite/PostgreSQL · Go collaborator.

---

## Install & run fast

### Desktop (recommended)

Download installer from [Releases](https://github.com/Terminalkid09/Nyx/releases). Windows NSIS/portable, macOS DMG, Linux AppImage/deb. No Python required.

Packaged desktop uses token auth. **Windows app needs UAC** (`requireAdministrator`). See [docs/PACKAGING.md](docs/PACKAGING.md).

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

Proxy: `127.0.0.1:8080`. **Code default `PROXY_HOST=0.0.0.0`; set `PROXY_HOST=127.0.0.1` to bind loopback.** Never expose proxy to untrusted networks.

### Quality gates

```bash
cd backend && python -m pytest -q && python -m compileall backend/ -q
cd frontend && npm ci && npx tsc --noEmit && npx eslint src --ext .ts,.tsx --max-warnings 10000 && npm test && npm run build
cd desktop && npm ci
```

CI runs on **every branch** and PR. [docs/CI.md](docs/CI.md).

---

## Features

- **Traffic**: intercepting proxy, HTTPS, WebSockets, Site Map, HAR, PCAP, LAN capture, activity monitor.
- **MITM**: regular/transparent, ARP/DHCP/NDP/DNS spoofing, CA portal, QUIC blocking, WiFi AP, WinDivert. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
- **Scanning**: 210+ passive, ~150 active checks, custom regex, content discovery, Playwright crawler, scope/RoE, stealth, CVSS, dedupe. [docs/MODULES.md](docs/MODULES.md).
- **Tools**: Repeater, Fuzzer, Interceptor, Match&Replace, Sequencer, Comparer, Decoder, API inspector, session handling, A/B, auth tester.
- **Automation**: scheduled scans, webhooks, auto-report, auto-exploit, recommendations, scan policies/templates, OAST collaborator.
- **Reporting**: JSON/HTML/Markdown, OWASP/PCI-DSS/GDPR/NIS2/ISO, triage, evidence.
- **Hardening**: Host/Origin validation, `X-Nyx-Token`, `X-API-Key`, rate limits, audit, optional SQLCipher. [docs/SECURITY.md](docs/SECURITY.md).

---

## Documentation

| Doc | Use |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | system, request flow, scanner internals |
| [docs/MODULES.md](docs/MODULES.md) | generated complete module/check index |
| [docs/TESTING.md](docs/TESTING.md) | Track 1/2/3, test targets |
| [docs/TESTING_MITM.md](docs/TESTING_MITM.md) | MITM simulation + CA on/off |
| [docs/SECURITY.md](docs/SECURITY.md) | security posture + Tornado + production/dev-only |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | tools run + fixes + Bandit triage |
| [docs/PACKAGING.md](docs/PACKAGING.md) | PyInstaller/Electron packaging |
| [docs/CI.md](docs/CI.md) | CI triggers + gates |
| [docs/threat-model.md](docs/threat-model.md) | threat model |
| [docs/NYX_USER_GUIDE.md](docs/NYX_USER_GUIDE.md) | per-tab guide |
| [docs/NYX_TEST_MATRIX.md](docs/NYX_TEST_MATRIX.md) | API coverage matrix |
| [docs/REFERENCE.md](docs/REFERENCE.md) | full original long reference |
| [CHANGELOG.md](CHANGELOG.md) | user-visible changes |

---

## Environment

`DATABASE_URL`, `NYX_HOME`, `PROXY_HOST`, `PROXY_PORT`, `API_HOST`, `API_PORT`, `MAX_BODY_SIZE_BYTES`, `NYX_SQLCIPHER_KEY`, `API_REQUIRE_SESSION_TOKEN`, `PLAYWRIGHT_BROWSERS_PATH`, `NYX_FRONTEND_DIST`. Full table in `docs/REFERENCE.md`. `API_HOST=127.0.0.1`; `PROXY_HOST=127.0.0.1` recommended.

MIT.
