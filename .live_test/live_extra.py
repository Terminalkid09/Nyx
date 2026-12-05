"""Live checks that go beyond the 17-flow sweep.

Covers the features the operator asked to see exercised against a real target:
repeater header/body modification, proxy match-replace, the interceptor
pause/modify/forward cycle, stealth headers on a fuzz job, the site map and
packet capture.

Run against a live backend (default 8010) and the local target on 8099.
"""
import json
import os
import socket
import subprocess
import sys
import threading
import time
import uuid

import httpx

BASE = os.environ.get("NYX_BASE", "http://127.0.0.1:8010")
TARGET = os.environ.get("NYX_TARGET", "http://127.0.0.1:8099")
PROXY_PORT = os.environ.get("NYX_PROXY_PORT", "8180")


def _lan_ip() -> str:
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("8.8.8.8", 80))
        return probe.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        probe.close()


LAN = os.environ.get("NYX_LAN", _lan_ip())
TARGET_LAN = f"http://{LAN}:8099"
PROXY = f"http://{LAN}:{PROXY_PORT}"

TOKEN = os.environ.get("NYX_TOKEN", "")
client = httpx.Client(timeout=60, headers={"X-Nyx-Token": TOKEN} if TOKEN else None)
results: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ((" — " + detail[:260]) if detail else ""))


def api(method: str, path: str, **kwargs):
    try:
        response = client.request(method, BASE + path, **kwargs)
    except Exception as exc:  # noqa: BLE001
        return None, f"EXC {exc}"
    if response.status_code >= 400:
        return None, f"{response.status_code} {response.text[:200]}"
    try:
        return response.json(), ""
    except ValueError:
        return response.text, ""


def main() -> int:
    # ── session + scope + RoE ───────────────────────────────────────────────
    session, err = api("POST", "/api/sessions", json={"name": "live-extra-" + uuid.uuid4().hex[:6]})
    if not session:
        record("session create", False, err)
        return 1
    sid = session["id"]

    for pattern in ("127.0.0.1", LAN):
        api("POST", "/api/scope/", json={
            "session_id": sid, "name": "live-" + pattern, "rule_type": "include",
            "pattern": pattern, "is_regex": False, "enabled": True,
        })
    # Proxied traffic is stored against the proxy's active session; without
    # this the site map for the new session is empty by design.
    api("PATCH", "/api/proxy/session", json={"session_id": sid})
    roe, err = api("POST", "/api/roe", json={"name": "live", "targets": ["127.0.0.1", LAN], "max_rps": 0})
    if roe:
        api("POST", f"/api/roe/{roe['id']}/activate")
        api("POST", f"/api/roe/{roe['id']}/verify")

    # ── repeater: header and body reach the target ──────────────────────────
    body, err = api("POST", "/api/repeater/send", json={
        "method": "POST", "url": TARGET + "/echo",
        "headers": {"X-Header-Test": "live-value", "Content-Type": "text/plain"},
        "body": "body-live-value", "session_id": sid,
    })
    if body and body.get("status") == 200:
        try:
            echoed = json.loads(body.get("body") or "{}")
        except ValueError:
            echoed = {}
        record(
            "repeater modifies headers and body",
            echoed.get("headers", {}).get("X-Header-Test") == "live-value"
            and echoed.get("body") == "body-live-value",
            json.dumps({"header": echoed.get("headers", {}).get("X-Header-Test"), "body": echoed.get("body")})[:200],
        )
    else:
        record("repeater modifies headers and body", False, err or str(body)[:200])

    # ── match-replace: a proxy rule rewrites a request header ──────────────
    # Match-replace rewrites header *values*; a pattern containing the
    # serialized "Name: value" line would never match.
    rule, err = api("POST", "/api/match-replace/", json={
        "session_id": sid, "name": "live-header", "scope": "request_header",
        "match_type": "string", "match_pattern": "original-value",
        "replacement": "replaced-value", "is_regex": False, "enabled": True,
    })
    if rule:
        time.sleep(1)
        try:
            with httpx.Client(proxy=PROXY, timeout=30) as proxied:
                response = proxied.get(
                    TARGET_LAN + "/echo", headers={"X-Original": "original-value"}
                )
            echoed = response.json()
            record(
                "match-replace rewrites a live request header",
                str(echoed.get("headers", {}).get("X-Original", "")) == "replaced-value",
                f"x-original={echoed.get('headers', {}).get('X-Original')}",
            )
        except Exception as exc:  # noqa: BLE001
            record("match-replace rewrites a live request header", False, f"EXC {exc}")
        api("DELETE", f"/api/match-replace/{rule['id']}")
    else:
        record("match-replace rewrites a live request header", False, err)

    # ── interceptor: pause, modify and forward ─────────────────────────────
    status, _ = api("GET", "/api/interceptor/status")
    if not (status or {}).get("enabled"):
        api("POST", "/api/interceptor/toggle")
    irule, err = api("POST", "/api/interceptor/rules", json={
        "session_id": sid, "name": "live-intercept", "scope": "request",
        "intercept_on_match": True, "match_type": "contains",
        "match_pattern": "/echo?intercept", "is_regex": False,
    })
    if irule:
        captured: dict = {}

        def send_paused():
            try:
                with httpx.Client(proxy=PROXY, timeout=40) as proxied:
                    response = proxied.get(
                        TARGET_LAN + "/echo?intercept=1",
                        headers={"X-Before": "original"},
                    )
                captured["status"] = response.status_code
                captured["body"] = response.text
            except Exception as exc:  # noqa: BLE001
                captured["error"] = str(exc)

        thread = threading.Thread(target=send_paused, daemon=True)
        thread.start()

        item = None
        for _ in range(40):
            time.sleep(0.5)
            paused, _ = api("GET", "/api/interceptor/paused")
            if isinstance(paused, list):
                item = next((p for p in paused if "/echo?intercept" in str(p.get("path", ""))), None)
                if item:
                    break

        if item:
            headers = dict(item.get("headers") or {})
            headers["X-Injected"] = "live"
            forwarded, ferr = api(
                "POST", f"/api/interceptor/forward/{item['id']}",
                json={"headers": headers},
            )
            record("interceptor paused a matching request", forwarded is not None, ferr)
        else:
            record("interceptor paused a matching request", False, "no paused item within 20s")

        thread.join(timeout=20)
        if captured.get("body"):
            try:
                echoed = json.loads(captured["body"])
            except ValueError:
                echoed = {}
            record(
                "interceptor forwarded the modified header",
                captured.get("status") == 200
                and echoed.get("headers", {}).get("X-Injected") == "live",
                f"status={captured.get('status')} injected={echoed.get('headers', {}).get('X-Injected')}",
            )
        else:
            record("interceptor forwarded the modified header", False, captured.get("error", "no response"))

        api("DELETE", f"/api/interceptor/rules/{irule['id']}")
    else:
        record("interceptor paused a matching request", False, err)
        record("interceptor forwarded the modified header", False, "rule not created")

    current, _ = api("GET", "/api/interceptor/status")
    if (current or {}).get("enabled"):
        api("POST", "/api/interceptor/toggle")

    # ── site map + passive stats reflect the live session ──────────────────
    sitemap, err = api("GET", f"/api/requests/sitemap?session_id={sid}&limit=500")
    record(
        "site map aggregates the session",
        bool(sitemap and sitemap.get("total_hosts", 0) >= 1 and sitemap.get("total_paths", 0) >= 1),
        json.dumps({k: sitemap.get(k) for k in ("total_hosts", "total_paths", "truncated")}) if sitemap else err,
    )
    stats, err = api("GET", "/api/findings/passive/stats")
    record(
        "passive statistics are live",
        bool(stats and stats.get("available") and stats.get("checks", 0) > 0),
        json.dumps({k: stats.get(k) for k in ("checks", "responses_analysed", "duplicates_skipped", "checks_failed")}) if stats else err,
    )

    # ── stealth: browser UA on a real fuzz job ─────────────────────────────
    api("PUT", "/api/stealth", json={"profile": "balanced"})
    fuzz, err = api("POST", "/api/fuzzer/jobs", json={
        "session_id": sid,
        "base_request_id": "00000000-0000-0000-0000-000000000010",
        "request_template": (
            "GET /echo?q=§x§ HTTP/1.1\r\n"
            f"Host: {LAN}:8099\r\n\r\n"
        ),
        "attack_type": "sniper",
        "positions": [{"name": "x", "wordlist_path": "sqli.txt"}],
        "grep_matches": [], "extractors": [], "rate_limit_rps": 0,
    })
    if fuzz:
        for _ in range(60):
            time.sleep(0.5)
            job, _ = api("GET", f"/api/fuzzer/jobs/{fuzz['id']}")
            if (job or {}).get("status") in ("done", "cancelled", "failed"):
                break
        rows, _ = api("GET", f"/api/fuzzer/jobs/{fuzz['id']}/results?limit=5")
        items = rows.get("items", rows) if isinstance(rows, dict) else (rows or [])
        blob = " ".join(str(r.get("response") or "") for r in items[:5])
        record(
            "fuzzer sends browser-like headers under stealth",
            "Mozilla/5.0" in blob and "Nyx/" not in blob,
            f"n={len(items)} ua={'Mozilla' if 'Mozilla/5.0' in blob else 'missing'}",
        )
    else:
        record("fuzzer sends browser-like headers under stealth", False, err)
    stealth, err = api("GET", "/api/stealth")
    record(
        "stealth counters advance",
        bool(stealth and stealth.get("stats", {}).get("requests_paced", 0) > 0),
        json.dumps(stealth.get("stats")) if stealth else err,
    )

    # ── packet capture (needs Npcap; report the real outcome) ──────────────
    interfaces, err = api("GET", "/api/network/interfaces")
    iface = None
    if isinstance(interfaces, list):
        iface = next((i for i in interfaces if i.get("is_default") and not i.get("is_loopback")), None)
        iface = iface or next((i for i in interfaces if i.get("ipv4") and not i.get("is_loopback")), None)
    if iface:
        started, serr = api("POST", "/api/network/capture/start", json={
            "interface": iface["name"], "bpf_filter": "tcp or udp or arp or icmp",
        })
        if started:
            try:
                client.get(TARGET + "/?capture=1")
                client.get(TARGET_LAN + "/?capture=2")
                # ICMP guarantees a decodable protocol frame even on a quiet
                # network; without it a 3-second sample can legitimately have
                # packets but no ARP/DNS/ICMP frame.
                subprocess.run(
                    ["ping", "-n", "3", "192.168.1.1"],
                    capture_output=True, timeout=20,
                )
            except Exception:
                pass
            time.sleep(3)
            net, _ = api("GET", "/api/network/status")
            packets, _ = api("GET", "/api/network/packets?limit=20")
            frames, _ = api("GET", "/api/network/frames?limit=20")
            export = client.get(BASE + "/api/network/export")
            record(
                "packet capture records traffic",
                bool(net and net.get("running") and net.get("stats", {}).get("packets_total", 0) > 0),
                json.dumps({k: (net or {}).get(k) for k in ("interface", "packets_buffered", "frames_buffered")})[:200],
            )
            record(
                "packet and frame views return data",
                bool(packets) and isinstance(frames, list) and len(frames) > 0,
                f"packets={len(packets) if isinstance(packets, list) else '?'} frames={len(frames) if isinstance(frames, list) else '?'}",
            )
            record(
                "pcap export downloads",
                export.status_code == 200 and len(export.content) > 24,
                f"{export.status_code} {len(export.content)} bytes",
            )
            api("POST", "/api/network/capture/stop")
        else:
            record("packet capture records traffic", False, serr)
            record("packet and frame views return data", False, "capture did not start")
            record("pcap export downloads", False, "capture did not start")
    else:
        record("packet capture records traffic", False, err or "no capturable interface")
        record("packet and frame views return data", False, "no capturable interface")
        record("pcap export downloads", False, "no capturable interface")

    udp, err = api("GET", "/api/mitm/udp")
    record("UDP/QUIC policy endpoint responds", udp is not None, err or str(udp)[:160])

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    for name, _, detail in failed:
        print("  FAILED:", name, "—", detail[:200])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
