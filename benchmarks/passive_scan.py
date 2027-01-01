"""Passive-only scan of an authorized site.

This harness uses Nyx's real passive check set, but never sends an attack
payload: GET only, same origin, no forms, no login/admin paths, no directory
discovery. It obeys robots.txt sitemap hints, caps requests and rate-limits
them. The raw report is written to the ignored ``benchmarks/results/`` tree; the
committed documentation contains only the sanitized summary.

Example (authorized owner):
    PYTHONPATH=backend python benchmarks/passive_scan.py \
      --base-url https://www.photosamo.com/ --max-pages 300 --rps 2
"""
from __future__ import annotations

import argparse
import asyncio
import json
import time
import urllib.parse
import urllib.robotparser
from collections import deque
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path

import httpx

from modules.scanner.finding_metadata import derive_finding_metadata
from modules.scanner.passive.scanner import PassiveScanner


class _NoopBus:
    async def publish(self, *_args, **_kwargs) -> None:
        return None


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() not in {"a", "area"}:
            return
        for name, value in attrs:
            if name.lower() == "href" and value:
                self.links.append(value)


EXCLUDED_PREFIXES = (
    "/wp-admin",
    "/wp-login",
    "/login",
    "/admin",
    "/cart",
    "/checkout",
    "/my-account",
    "/account",
    "/xmlrpc.php",
    "/feed",
    "/comments/feed",
    "/trackback",
)

# Assets do not contain forms or useful response-body findings. They would
# consume the page budget and multiply missing-header noise.
ASSET_SUFFIXES = (
    ".jpg", ".jpeg", ".png", ".gif", ".svg", ".webp", ".ico",
    ".css", ".js", ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".webm", ".pdf", ".zip", ".gz",
)


def _same_origin(url: str, base: urllib.parse.ParseResult) -> bool:
    parsed = urllib.parse.urlparse(url)
    return parsed.scheme in {"http", "https"} and parsed.netloc.lower() == base.netloc.lower()


def _normalise(url: str, base: urllib.parse.ParseResult) -> str | None:
    parsed = urllib.parse.urlparse(url)
    if not _same_origin(url, base):
        return None
    path = parsed.path or "/"
    if any(path.startswith(prefix) for prefix in EXCLUDED_PREFIXES):
        return None
    if parsed.query:
        # Query strings can trigger actions on a CMS. The passive run stays on
        # canonical pages only; no parameter fuzzing or form submission.
        return None
    if path.lower().endswith(ASSET_SUFFIXES):
        return None
    return urllib.parse.urlunparse(
        ("https" if parsed.scheme == "https" else parsed.scheme,
         base.netloc, path, "", "", "")
    )


def _parse_sitemap(text: str) -> list[str]:
    import re

    return re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", text, flags=re.IGNORECASE)


def _robots_sitemaps(text: str) -> tuple[list[str], urllib.robotparser.RobotFileParser]:
    parser = urllib.robotparser.RobotFileParser()
    parser.parse(text.splitlines())
    sitemaps = [
        line.split(":", 1)[1].strip()
        for line in text.splitlines()
        if line.lower().startswith("sitemap:")
    ]
    return sitemaps, parser


def _text_body(response: httpx.Response, limit: int = 2_000_000) -> str:
    content_type = (response.headers.get("content-type") or "").lower()
    if not any(kind in content_type for kind in ("text/", "json", "xml", "javascript")):
        return ""
    text = response.text
    return text[:limit]


def _redact(value: str) -> str:
    import re

    text = re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "[email]", value)
    text = re.sub(r"(?i)(api[_-]?key|secret|token|password)\s*[=:]\s*\S+", r"\1=[redacted]", text)
    return text[:600]


async def _run(args) -> dict:
    base = urllib.parse.urlparse(args.base_url)
    if base.scheme not in {"http", "https"} or not base.netloc:
        raise SystemExit("--base-url must be an absolute http(s) URL")

    scanner = PassiveScanner(_NoopBus())
    started = datetime.now(timezone.utc)
    queue: deque[str] = deque([_normalise(args.base_url, base) or args.base_url])
    for hint in ("/robots.txt", "/sitemap.xml"):
        normalised = _normalise(urllib.parse.urljoin(args.base_url, hint), base)
        if normalised:
            queue.append(normalised)
    seen: set[str] = set()
    findings: dict[tuple, dict] = {}
    stats = {
        "requested": 0,
        "ok": 0,
        "errors": 0,
        "skipped": 0,
        "checks_run": 0,
        "checks_failed": 0,
    }
    robots_parser: urllib.robotparser.RobotFileParser | None = None
    interval = 1.0 / max(args.rps, 0.1)
    last_request = 0.0

    headers = {
        "User-Agent": "Nyx-Passive-Scan/2.0 (authorized-owner; +https://www.photosamo.com/)",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    async with httpx.AsyncClient(
        headers=headers,
        follow_redirects=False,
        verify=args.verify_tls,
        timeout=args.timeout,
    ) as client:
        while queue and stats["requested"] < args.max_pages:
            url = queue.popleft()
            if url in seen:
                continue
            seen.add(url)
            if robots_parser is not None and not robots_parser.can_fetch(headers["User-Agent"], url):
                stats["skipped"] += 1
                continue

            wait = interval - (time.monotonic() - last_request)
            if wait > 0:
                await asyncio.sleep(wait)
            last_request = time.monotonic()
            stats["requested"] += 1
            try:
                response = await client.get(url)
            except Exception as exc:
                stats["errors"] += 1
                print(f"ERROR {url}: {exc}")
                continue
            if response.status_code >= 400:
                stats["errors"] += 1
                continue
            stats["ok"] += 1

            if url.endswith("/robots.txt"):
                sitemaps, robots_parser = _robots_sitemaps(response.text)
                for sitemap in sitemaps:
                    normalised = _normalise(sitemap, base)
                    if normalised:
                        queue.append(normalised)
            elif url.endswith(("sitemap.xml", "sitemap_index.xml")):
                for item in _parse_sitemap(response.text):
                    normalised = _normalise(item, base)
                    if normalised:
                        queue.append(normalised)
            else:
                parser = _LinkParser()
                try:
                    parser.feed(response.text)
                except Exception:
                    pass
                for link in parser.links:
                    normalised = _normalise(urllib.parse.urljoin(url, link), base)
                    if normalised:
                        queue.append(normalised)

            event = {
                "method": "GET",
                "url": str(response.url),
                "status": response.status_code,
                "request_headers": dict(response.request.headers),
                "headers": dict(response.headers),
                "body": _text_body(response),
                "response_body": _text_body(response),
                "request_body": "",
                "session_id": "photosamo-passive",
            }
            for check in scanner.checks:
                stats["checks_run"] += 1
                try:
                    results = await asyncio.wait_for(check.run(event, {}), timeout=2.0)
                except Exception:
                    stats["checks_failed"] += 1
                    continue
                for result in results:
                    if not result.triggered:
                        continue
                    derive_finding_metadata(result, event)
                    key = (
                        check.name,
                        result.cwe or "",
                        result.title,
                        result.param or "",
                        result.location or "",
                    )
                    item = findings.setdefault(
                        key,
                        {
                            "check": check.name,
                            "title": result.title,
                            "severity": result.severity,
                            "cwe": result.cwe,
                            "param": result.param,
                            "location": result.location,
                            "confidence": result.confidence,
                            "evidence": _redact(result.evidence or ""),
                            "remediation": result.remediation,
                            "urls": [],
                        },
                    )
                    if url not in item["urls"]:
                        item["urls"].append(url)

    ordered = sorted(
        findings.values(),
        key=lambda item: (
            {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(item["severity"], 5),
            item["title"],
        ),
    )
    for item in ordered:
        item["occurrences"] = len(item["urls"])
        item["urls"] = item["urls"][:20]

    return {
        "scan": {
            "base_url": args.base_url,
            "started_at": started.isoformat(),
            "finished_at": datetime.now(timezone.utc).isoformat(),
            "max_pages": args.max_pages,
            "rps": args.rps,
            "passive_only": True,
            "no_forms": True,
            "no_login_or_admin": True,
            "no_discovery": True,
            "same_origin": True,
            "stats": stats,
            "excluded_prefixes": list(EXCLUDED_PREFIXES),
        },
        "summary": {
            "findings": len(ordered),
            "by_severity": {
                severity: sum(1 for item in ordered if item["severity"] == severity)
                for severity in ("critical", "high", "medium", "low", "info")
            },
        },
        "findings": ordered,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="https://www.photosamo.com/")
    parser.add_argument("--max-pages", type=int, default=300)
    parser.add_argument("--rps", type=float, default=2.0)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--no-verify-tls", action="store_true")
    parser.add_argument(
        "--output",
        default="benchmarks/results/photosamo-passive.json",
    )
    args = parser.parse_args()
    args.verify_tls = not args.no_verify_tls
    report = asyncio.run(_run(args))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    for item in report["findings"][:40]:
        print(f"[{item['severity']}] {item['title']} ({item['occurrences']} URLs)")
    print(f"report: {output}")


if __name__ == "__main__":
    main()
