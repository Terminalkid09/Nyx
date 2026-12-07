"""Browser smoke test for the built SPA served by the live backend.

Loads every primary route, fails on the route error card or uncaught page
errors, and exercises the new Site Map and Scan Stealth controls.
"""
import json
import os
import sys
import time

from playwright.sync_api import sync_playwright

BASE = os.environ.get("NYX_BASE", "http://127.0.0.1:8010")
ROUTES = [
    "/dashboard", "/proxy", "/sitemap", "/repeater", "/scanner",
    "/scanner/active", "/fuzzer", "/interceptor", "/mitm", "/network",
    "/settings", "/content-discovery", "/crawler", "/match-replace",
    "/auth-scan", "/auto-exploit", "/triage", "/reporter",
]
results: list[tuple[str, bool, str]] = []


def record(name: str, ok: bool, detail: str = "") -> None:
    results.append((name, ok, detail))
    print(("PASS " if ok else "FAIL ") + name + ((" — " + detail[:240]) if detail else ""))


def main() -> int:
    console_errors: list[str] = []
    page_errors: list[str] = []
    failed_requests: list[str] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True, timeout=30000)
        context = browser.new_context(viewport={"width": 1440, "height": 900})
        page = context.new_page()
        page.add_init_script(
            "localStorage.setItem('nyx_onboarding_complete','true');"
            "localStorage.setItem('nyx_tutorial_dismissed','true');"
        )
        token = os.environ.get("NYX_TOKEN", "")
        if token:
            page.add_init_script(
                "window.nyxDesktop = { getSessionToken: async () => "
                + json.dumps(token)
                + ", getApiKey: async () => null };"
            )
        page.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
        page.on("pageerror", lambda exc: page_errors.append(str(exc)))
        page.on("requestfailed", lambda req: failed_requests.append(f"{req.method} {req.url} {req.failure}"))

        response = page.goto(BASE + "/", wait_until="load", timeout=45000)
        record("SPA loads", bool(response and response.status == 200), f"status={response.status if response else '?'}")
        page.wait_for_timeout(1200)

        for route in ROUTES:
            page.goto(BASE + route, wait_until="load", timeout=45000)
            page.wait_for_timeout(500)
            crashed = page.get_by_text("This page hit an unexpected error").count() > 0
            body = page.locator("body").inner_text()
            record(f"route {route} renders", not crashed and len(body.strip()) > 50,
                   "error card" if crashed else f"{len(body)} chars")

        # Site Map: the heading and the empty/loaded state must both render.
        page.goto(BASE + "/sitemap", wait_until="load", timeout=45000)
        page.wait_for_timeout(800)
        sitemap_text = page.locator("body").inner_text()
        record("Site Map page shows its tree", "Site Map" in sitemap_text, sitemap_text[:120].replace("\n", " "))
        page.screenshot(path=".live_test/sitemap.png", full_page=True)

        # Scan Stealth: switch to paranoid, then back to balanced.
        page.goto(BASE + "/settings", wait_until="load", timeout=45000)
        page.wait_for_timeout(1000)
        record("Settings shows Scan Stealth", page.get_by_text("Scan Stealth").count() > 0)
        selects = page.locator("select")
        record("Stealth profile selector present", selects.count() >= 2, f"selects={selects.count()}")
        if selects.count() >= 2:
            stealth_select = selects.last
            stealth_select.select_option("paranoid")
            page.get_by_role("button", name="Apply").click()
            page.wait_for_timeout(1200)
            record(
                "Stealth profile applies live",
                page.get_by_text("Stealth profile set to paranoid").count() > 0,
                page.locator("body").inner_text()[-300:].replace("\n", " "),
            )
            stealth_select.select_option("balanced")
            page.get_by_role("button", name="Apply").click()
            page.wait_for_timeout(800)
        page.screenshot(path=".live_test/settings.png", full_page=True)

        browser.close()

    record("no uncaught page errors", not page_errors, "; ".join(page_errors[:3]))
    # 404s for optional endpoints are not product errors; log them separately.
    record("no console errors", not console_errors, "; ".join(console_errors[:3]))
    if failed_requests:
        print("NOTE failed requests:", "; ".join(failed_requests[:8]))

    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    for name, _, detail in failed:
        print("  FAILED:", name, "—", detail[:200])
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
