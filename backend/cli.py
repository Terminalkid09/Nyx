"""§11.6 — headless ``nyx scan`` for CI.

Run from the repository root with ``PYTHONPATH=backend python -m cli scan ...``
or ``python backend/cli.py scan ...``. The command never starts the API/proxy
server; it runs the active scanner, prints/writes a JSON report and returns a
CI-friendly exit code.

Exit codes: 0 = clean (or findings below --fail-on), 1 = findings at/above the
threshold, 2 = usage/scan error.
"""
import argparse
import asyncio
import json
import logging
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlparse

from core.scope import ScopeViolation, make_scope_checker
from modules.scanner.active.scanner import ActiveScanner

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
DEFAULT_FAIL_ON = "high"


def _scope_allows(url: str, patterns: list[str]) -> bool:
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    for raw in patterns:
        pattern = raw.strip().lower()
        if not pattern:
            continue
        if "://" in pattern:
            if url.lower().startswith(pattern.rstrip("/")):
                return True
            continue
        pattern = pattern.removeprefix("*.").lstrip(".")
        if host == pattern or host.endswith("." + pattern):
            return True
    return False


def _build_scope_checker(session_id, scope_patterns: list[str]):
    db_checker = make_scope_checker(session_id)

    async def checker(url: str):
        # --scope is an additional allowlist, never a way to bypass DB rules.
        if scope_patterns and not _scope_allows(url, scope_patterns):
            return False, "cli-scope"
        return await db_checker(url)

    return checker


def _base_request(args) -> dict:
    headers: dict[str, str] = {}
    for raw in args.header or []:
        if ":" not in raw:
            raise ValueError(f"invalid --header (expected 'Name: value'): {raw!r}")
        key, value = raw.split(":", 1)
        if not key.strip():
            raise ValueError(f"invalid --header (empty name): {raw!r}")
        headers[key.strip()] = value.strip()
    return {
        "method": args.method.upper(),
        "url": args.target,
        "headers": headers,
        "body": args.body,
    }


def _target_params(args) -> list[str]:
    if args.param:
        return args.param
    parsed = urlparse(args.target)
    params = [name for name, _ in parse_qsl(parsed.query, keep_blank_values=True)]
    return params or [""]


def _severity_rank(value) -> int:
    return SEVERITY_ORDER.get(str(value).lower(), 0)


def _write_report(report: dict, out: str | None) -> None:
    payload = json.dumps(report, indent=2, default=str)
    if out and out != "-":
        Path(out).write_text(payload + "\n", encoding="utf-8")
    else:
        print(payload)


async def run_scan(args) -> int:
    from core.storage.database import init_db

    parsed = urlparse(args.target)
    if (parsed.scheme or "").lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError("--target must be an absolute http(s) URL")

    await init_db()
    base = _base_request(args)
    params = _target_params(args)
    checks = [c.strip() for c in (args.checks or "").split(",") if c.strip()] or None

    scanner = ActiveScanner()
    started_at = datetime.now(timezone.utc)
    started = time.monotonic()
    outcome = await scanner.scan(
        base,
        params,
        checks_filter=checks,
        depth=args.depth,
        scope_checker=_build_scope_checker(args.session_id, args.scope or []),
        check_timeout=args.check_timeout,
        total_budget=args.budget,
        max_concurrent_checks=args.concurrency,
        rate_limit_per_second=args.rate_limit,
    )
    elapsed = round(time.monotonic() - started, 3)

    findings = list(outcome.results)
    summary = {name: 0 for name in SEVERITY_ORDER}
    for finding in findings:
        summary[str(finding.get("severity", "info")).lower()] = (
            summary.get(str(finding.get("severity", "info")).lower(), 0) + 1
        )

    threshold = None if args.fail_on == "none" else SEVERITY_ORDER[args.fail_on]
    failed = threshold is not None and any(
        _severity_rank(f.get("severity")) >= threshold for f in findings
    )
    report = {
        "tool": "nyx",
        "target": args.target,
        "method": base["method"],
        "depth": args.depth,
        "started_at": started_at.isoformat(),
        "elapsed_seconds": elapsed,
        "checks_run": outcome.checks_run,
        "checks_total": outcome.checks_total,
        "timed_out": outcome.timed_out,
        "truncated": outcome.truncated,
        "fail_on": args.fail_on,
        "summary": summary,
        "findings": findings,
        "passed": not failed,
    }
    _write_report(report, args.out)
    return 1 if failed else 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nyx",
        description="Nyx headless scanner (CI mode).",
    )
    parser.add_argument("--version", action="version", version="nyx 1.0.0")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser(
        "scan",
        help="Run an active scan against one target",
        description=(
            "Run active checks without starting the API server. Findings are "
            "printed as JSON; use --out to write a file."
        ),
    )
    scan.add_argument("--target", required=True, help="Absolute http(s) URL")
    scan.add_argument("--method", default="GET", help="HTTP method (default GET)")
    scan.add_argument("--header", action="append", default=[], help="Header 'Name: value' (repeatable)")
    scan.add_argument("--body", default=None, help="Request body")
    scan.add_argument("--param", action="append", default=[], help="Parameter to test (repeatable)")
    scan.add_argument("--checks", default=None, help="Comma-separated check names/substrings")
    scan.add_argument("--depth", choices=("fast", "balanced", "deep"), default="balanced")
    scan.add_argument("--scope", action="append", default=[], help="Additional host/URL allowlist (repeatable)")
    scan.add_argument("--session-id", type=uuid.UUID, default=None, help="Session whose scope rules apply")
    scan.add_argument("--check-timeout", type=float, default=None, help="Per-check deadline in seconds")
    scan.add_argument("--budget", type=float, default=None, help="Whole-scan budget in seconds")
    scan.add_argument("--concurrency", type=int, default=4, help="Parallel checks (default 4)")
    scan.add_argument("--rate-limit", type=float, default=0.0, help="Check starts per second (0 = off)")
    scan.add_argument("--fail-on", choices=("none", "info", "low", "medium", "high", "critical"), default=DEFAULT_FAIL_ON)
    scan.add_argument("--out", default=None, help="Report path ('-' for stdout)")
    scan.add_argument("-v", "--verbose", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO if getattr(args, "verbose", False) else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        return asyncio.run(run_scan(args))
    except ScopeViolation as exc:
        print(f"nyx: scope error: {exc}", file=sys.stderr)
    except (ValueError, OSError) as exc:
        print(f"nyx: error: {exc}", file=sys.stderr)
    except KeyboardInterrupt:
        print("nyx: interrupted", file=sys.stderr)
        return 130
    except Exception as exc:
        if getattr(args, "verbose", False):
            logging.exception("scan failed")
        print(f"nyx: unexpected error: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
