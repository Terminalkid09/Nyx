"""Shared parameter matrix for active checks.

The existing checks are query-only: each one builds ``?param=payload`` itself.
This driver complements them. It discovers every input location, sends a
baseline and a benign control, then mutates one parameter at a time and only
reports a family when the probe differs from both the baseline and the control.

It intentionally covers the non-query locations (form, JSON, XML, multipart,
cookie, header, path) so the legacy query checks keep working unchanged and do
not produce duplicate findings.
"""

from __future__ import annotations

import asyncio
import html
import re
import uuid
from dataclasses import dataclass
from typing import Awaitable, Callable

import httpx

from modules.scanner.base_check import CheckResult, cap_payloads
from modules.scanner.context import ParameterRef, RequestContext

Guard = Callable[[str], Awaitable[bool]]

_SQL_ERROR_PATTERNS = (
    r"you have an error in your sql syntax",
    r"ORA-\d{5}",
    r"pg_query\(\): Query failed",
    r"Microsoft OLE DB Provider for SQL Server",
    r"sqlite3\.OperationalError",
    r"Unclosed quotation mark after",
    r"quoted string not properly terminated",
    r"SQLSTATE\[",
)

_HEADER_ONLY = {"header"}


@dataclass(frozen=True)
class Family:
    name: str
    check_tokens: tuple[str, ...]
    payloads: tuple[str, ...]
    cwe: str
    severity: str
    title: str


def _families(token: str) -> list[Family]:
    return [
        Family(
            "xss",
            ("xss",),
            (
                f"<svg/onload=nyx{token}()>",
                f"<nyx-{token}>",
                f"\"><img src=x onerror=nyx{token}()>",
            ),
            "CWE-79",
            "high",
            "Reflected XSS detected",
        ),
        Family(
            "sqli",
            ("sqli",),
            (
                "'",
                "\"",
                "1' OR '1'='1",
                "1 AND 1=CAST((SELECT version()) AS int)--",
            ),
            "CWE-89",
            "high",
            "SQL Injection detected",
        ),
        Family(
            "ssti",
            ("ssti", "template"),
            (
                "{{827*3}}",
                "${827*3}",
                "<%= 827*3 %>",
            ),
            "CWE-1336",
            "high",
            "Server-Side Template Injection detected",
        ),
        Family(
            "lfi",
            ("lfi", "traversal"),
            (
                "../../../../etc/passwd",
                "....//....//....//etc/passwd",
            ),
            "CWE-22",
            "high",
            "Local File Inclusion detected",
        ),
        Family(
            "open_redirect",
            ("redirect",),
            (
                f"//nyx-{token}.invalid/",
                f"https://nyx-{token}.invalid/",
            ),
            "CWE-601",
            "medium",
            "Open Redirect detected",
        ),
    ]


def selected_families(checks_filter: list[str] | None, token: str) -> list[Family]:
    families = _families(token)
    if not checks_filter:
        return families
    lowered = [name.lower() for name in checks_filter]
    selected = []
    for family in families:
        if any(token_name in check for check in lowered for token_name in family.check_tokens):
            selected.append(family)
    return selected


class MatrixScanner:
    """Run the matrix with the parser's scope/RoE gates on every probe."""

    def __init__(
        self,
        *,
        guard: Guard,
        timeout: float = 15.0,
        max_targets: int = 16,
        max_payloads: int = 4,
        client: httpx.AsyncClient | None = None,
    ):
        self.guard = guard
        self.timeout = timeout
        self.max_targets = max(1, max_targets)
        self.max_payloads = max(0, max_payloads)
        self._client = client
        self._owned_client = client is None

    async def run(
        self,
        base_request: dict,
        checks_filter: list[str] | None = None,
        locations: set[str] | None = None,
    ) -> list[CheckResult]:
        token = uuid.uuid4().hex[:8]
        families = selected_families(checks_filter, token)
        if not families:
            return []

        context = RequestContext.from_event(base_request)
        refs = context.parameters(locations)
        # Headers are numerous and mostly transport metadata; the context
        # already removed Host/Content-Length/Connection. Cap the number of
        # header probes so one request cannot explode into 30 tests.
        filtered = [ref for ref in refs if ref.location != "header" or _interesting_header(ref.name)]
        refs = (filtered or refs)[: self.max_targets]
        if not refs:
            return []

        client = self._client or httpx.AsyncClient(
            verify=False,
            timeout=self.timeout,
            follow_redirects=False,
        )
        try:
            results: list[CheckResult] = []
            baseline = await self._send(client, context.to_request())
            if baseline is None:
                return []
            for ref in refs:
                family_results = await self._scan_reference(
                    client, context, ref, families, baseline, token
                )
                results.extend(family_results)
            return results
        finally:
            if self._owned_client:
                await client.aclose()

    async def _scan_reference(
        self,
        client: httpx.AsyncClient,
        context: RequestContext,
        ref: ParameterRef,
        families: list[Family],
        baseline: httpx.Response,
        token: str,
    ) -> list[CheckResult]:
        results: list[CheckResult] = []
        for family in families:
            payloads = list(cap_payloads(list(family.payloads)))[: self.max_payloads]
            if not payloads:
                continue
            control = await self._send(
                client, context.mutate(ref, f"nyxctl{token}")
            )
            if control is None:
                continue
            hits: list[tuple[str, httpx.Response, str]] = []
            for payload in payloads:
                probe = await self._send(client, context.mutate(ref, payload))
                if probe is None:
                    continue
                verdict = _evaluate(family.name, payload, baseline, control, probe, token)
                if verdict:
                    hits.append((payload, probe, verdict))
                    # One confirming payload is enough; a second independent
                    # signal upgrades the confidence instead of duplicating.
                    break
            if not hits:
                continue
            payload, probe, verdict = hits[0]
            confidence = "confirmed" if _has_independent_signal(family.name, probe, token) else "firm"
            results.append(
                CheckResult(
                    triggered=True,
                    severity=family.severity,
                    title=family.title,
                    description=(
                        f"{ref.location} parameter '{ref.pointer or ref.name}' "
                        f"reacted to a {family.name} probe; baseline and control "
                        f"did not."
                    ),
                    evidence=(
                        f"Location: {ref.location}\n"
                        f"Parameter: {ref.pointer or ref.name}\n"
                        f"Payload: {payload}\n"
                        f"Verdict: {verdict}\n"
                        f"Baseline status: {baseline.status_code}\n"
                        f"Control status: {control.status_code}\n"
                        f"Probe status: {probe.status_code}\n"
                        f"Probe snippet: {(probe.text or '')[:300]}"
                    ),
                    remediation=_remediation(family.name),
                    cwe=family.cwe,
                    param=ref.pointer or ref.name,
                    location=ref.location,
                    payload=payload,
                    confidence=confidence,
                    metadata={
                        "family": family.name,
                        "pointer": ref.pointer,
                        "baseline_status": baseline.status_code,
                        "control_status": control.status_code,
                        "probe_status": probe.status_code,
                        "token": token,
                    },
                )
            )
        return results

    async def _send(self, client: httpx.AsyncClient, request: dict) -> httpx.Response | None:
        url = str(request.get("url") or "")
        if not await self.guard(url):
            return None
        try:
            return await client.request(**_http_kwargs(request))
        except (httpx.HTTPError, ValueError):
            return None


def _http_kwargs(request: dict) -> dict:
    headers = {
        key: value
        for key, value in (request.get("headers") or {}).items()
        if key.lower() not in {"content-length", "host", "connection", "transfer-encoding"}
    }
    kwargs = {
        "method": str(request.get("method") or "GET").upper(),
        "url": str(request.get("url") or ""),
        "headers": headers,
    }
    content = request.get("content")
    if content is not None:
        kwargs["content"] = content.encode() if isinstance(content, str) else content
    return kwargs


def _interesting_header(name: str) -> bool:
    lowered = name.lower()
    return lowered.startswith("x-") or lowered in {
        "referer", "origin", "user-agent", "accept", "accept-language",
        "content-type", "authorization", "cookie",
    }


def _evaluate(
    family: str,
    payload: str,
    baseline: httpx.Response,
    control: httpx.Response,
    probe: httpx.Response,
    token: str,
) -> str | None:
    body = probe.text or ""
    baseline_body = baseline.text or ""
    control_body = control.text or ""
    content_type = (probe.headers.get("content-type") or "").lower()

    if family == "xss":
        if payload not in body:
            return None
        if payload in baseline_body or payload in control_body:
            return None
        if "html" not in content_type:
            return None
        if html.escape(payload) == payload:
            return None
        return "payload reflected unencoded in an HTML response"

    if family == "sqli":
        signature = next((pattern for pattern in _SQL_ERROR_PATTERNS if re.search(pattern, body, re.I)), None)
        if not signature:
            return None
        if re.search(signature, baseline_body, re.I) or re.search(signature, control_body, re.I):
            return None
        return f"database error signature matched ({signature})"

    if family == "ssti":
        if "2481" not in body or "2481" in baseline_body or "2481" in control_body:
            return None
        return "template expression evaluated to a value absent from baseline/control"

    if family == "lfi":
        signature = "root:x:0:0"
        if signature not in body or signature in baseline_body or signature in control_body:
            return None
        return "file contents returned only for the traversal probe"

    if family == "open_redirect":
        location = probe.headers.get("location") or ""
        if probe.status_code in (301, 302, 303, 307, 308) and f"nyx-{token}" in location:
            return f"redirect Location points at the canary host ({location})"
        if f"nyx-{token}.invalid" in body and f"nyx-{token}.invalid" not in control_body:
            return "canary redirect URL reflected in the response body"
        return None
    return None


def _has_independent_signal(family: str, probe: httpx.Response, token: str) -> bool:
    """A confirmed finding needs more than one family-specific anomaly.

    Reflection alone is firm, not confirmed: the browser may still encode it.
    An evaluated template or a real redirect is a direct effect and counts as
    confirmed.
    """
    if family in ("ssti", "lfi", "open_redirect"):
        return True
    if family == "sqli":
        return bool(re.search(r"(SQLSTATE\[|ORA-\d{5}|syntax)", probe.text or "", re.I))
    return False


def _remediation(family: str) -> str:
    return {
        "xss": "Encode output for the HTML/JS/URL context and use a strict CSP.",
        "sqli": "Use parameterised queries / prepared statements.",
        "ssti": "Do not build templates from user input; use a sandboxed engine.",
        "lfi": "Canonicalise paths against an allow-list and never concatenate user input.",
        "open_redirect": "Allow-list redirect destinations and reject absolute/protocol-relative URLs.",
    }.get(family, "Validate and encode the affected input on the server.")
