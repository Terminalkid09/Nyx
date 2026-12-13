"""Shared parameter matrix for active checks.

The existing checks are query-only: each one builds ``?param=payload`` itself.
This driver complements them. It discovers every input location, sends a
baseline and a benign control, then mutates one parameter at a time and only
reports a family when the probe differs from both the baseline and the control.

It intentionally covers the non-query locations (form, JSON, XML, multipart,
cookie, header, path) so the query checks keep working unchanged and do not
produce duplicate findings.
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
    r"SQLSyntaxErrorException",
    r"SQLITE_ERROR",
    r"Unexpected token",
    r"user lacks privilege or object not found",
    r"invalid SQL statement",
    r"syntax error in SQL statement",
    r"expecting \S+, found",
)

# Paired TRUE/FALSE conditions catch blind injection without a visible error.
# A pair is evaluated only after the error probes miss, so a normal scalar page
# change is not enough on its own.
_BOOLEAN_PAIRS = {
    "sqli": (
        ("1 AND 1=1", "1 AND 1=2"),
        ("1' AND '1'='1", "1' AND '1'='2"),
        ("1) AND 1=1--", "1) AND 1=2--"),
        ("1 AND 1=1--", "1 AND 1=2--"),
    ),
    # XPath has no comment syntax, so the pairs stay valid inside the
    # application's own quotes. A vulnerable predicate returns the normal
    # document for TRUE and the empty/error document for FALSE.
    "xpath": (
        ("' or '1'='1", "' or '1'='2"),
        ("1 or 1=1", "1 or 1=2"),
        ("' or count(/*)>0 or '", "' or count(/*)<0 or '"),
    ),
    # LDAP wildcard matching is the blind counterpart of filter injection: a
    # broad match returns records, a non-existent identity returns none.
    "ldap": (
        ("*", "nyxnosuchidentity"),
        ("admin*", "nyxnosuchidentity"),
        ("*)(uid=*))(|(uid=*", "nyxnosuchidentity"),
    ),
}


_LFI_MARKERS = (
    "root:x:0:0",
    "root:*:0:0",
    "[fonts]",
    "[extensions]",
    "[boot loader]",
    "[mci extensions]",
    "[mci extensions]",
    "for 16-bit app support",
)

_LDAP_ERROR_PATTERNS = (
    r"LDAPException",
    r"javax\.naming",
    r"Invalid DN",
    r"LDAP error",
    r"Protocol error",
)

_XPATH_ERROR_PATTERNS = (
    r"XPathException",
    r"javax\.xml\.xpath",
    r"Invalid XPath",
    r"XPathExpressionException",
    r"org\.apache\.xpath",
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
                f"\"><svg/onload=nyx{token}()>",
                f"'><svg/onload=nyx{token}()>",
                f"<img src=x onerror=nyx{token}()>",
                f"</script><svg/onload=nyx{token}()>",
                f"\"><img src=x onerror=nyx{token}()>",
                f"<nyx-{token}>",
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
                "\\",
                "1' AND 1=1--",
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
            ("lfi", "traversal", "path"),
            (
                # The working directory of a deployed app can sit ten or more
                # levels below the filesystem root (a packaged build, a deep
                # project path, Tomcat's temporary directory). Shallow probes
                # only escape into the project itself and never reach a system
                # file, so the deepest forms come first and stay inside the
                # fast profile's payload budget.
                "../../../../../../../../../../windows/win.ini",
                "../../../../../../../../../../etc/passwd",
                "..\\..\\..\\..\\..\\..\\..\\..\\..\\..\\windows\\win.ini",
                "../../../../../../../etc/passwd",
                "../../../../etc/passwd",
                "../../../../../etc/passwd",
                "..\\..\\..\\..\\windows\\win.ini",
                "..\\..\\..\\..\\..\\windows\\win.ini",
                "....//....//....//....//....//....//....//....//etc/passwd",
                "..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2f..%2fetc/passwd",
                "C:\\Windows\\win.ini",
                "/etc/passwd",
            ),
            "CWE-22",
            "high",
            "Local File Inclusion detected",
        ),
        Family(
            "cmdi",
            ("cmdi", "command"),
            (
                "& where cmd",
                "; uname",
                "; id",
                "& ver",
                "| where cmd",
                "; echo $((937*3))",
                "; expr 937 + 3",
                "$(id)",
                "&& id",
                "|| id",
                "`id`",
                "; printf 28%s 11",
            ),
            "CWE-78",
            "critical",
            "Command injection detected",
        ),
        Family(
            "ldap",
            ("ldap",),
            (
                "*)(uid=*))(|(uid=*",
                "*)(objectClass=*",
                "admin*",
            ),
            "CWE-90",
            "high",
            "LDAP injection detected",
        ),
        Family(
            "xpath",
            ("xpath",),
            (
                "' or '1'='1",
                "1 or 1=1",
                "' or count(/*)>0 or '",
            ),
            "CWE-643",
            "high",
            "XPath injection detected",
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
        target_params: list[str] | None = None,
    ) -> list[CheckResult]:
        token = uuid.uuid4().hex[:8]
        families = selected_families(checks_filter, token)
        if not families:
            return []

        context = RequestContext.from_event(base_request)
        refs = context.parameters(locations)
        # Headers are numerous and mostly transport metadata; the context
        # already removed Host/Content-Length/Connection. Cap the number of
        # header probes so one request cannot explode into 30 tests. Never
        # discard an explicitly selected header: a benchmark or a manual scan
        # may legitimately use a non-standard input header.
        selected_names = set(target_params or [])
        if selected_names:
            # A caller that names the input under test (the OWASP adapter, a
            # manual "scan this parameter" action) must not spend its budget on
            # every other path segment or transport header first.
            selected_refs = [
                ref for ref in refs
                if ref.name in selected_names or (ref.pointer or "") in selected_names
            ]
            if selected_refs:
                refs = selected_refs
        filtered = [
            ref for ref in refs
            if ref.location != "header"
            or _interesting_header(ref.name)
            or ref.name in selected_names
        ]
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
            if not hits and family.name in _BOOLEAN_PAIRS:
                # Error pages are often disabled. A paired TRUE/FALSE
                # condition is the next generic signal: a vulnerable query
                # returns the baseline page for TRUE and a different page for
                # FALSE, while a safe reflection normalises to the same body.
                boolean_hit = await self._boolean_paired(
                    client, context, ref, baseline, control, token, family.name
                )
                if boolean_hit:
                    hits.append(boolean_hit)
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

    async def _boolean_paired(
        self,
        client: httpx.AsyncClient,
        context: RequestContext,
        ref: ParameterRef,
        baseline: httpx.Response,
        control: httpx.Response,
        token: str,
        family: str,
    ) -> tuple[str, httpx.Response, str] | None:
        """Return a paired TRUE/FALSE hit, or None when both sides match."""
        baseline_norm = _normalise_pair(baseline.text or "", (ref.value,))
        baseline_len = len(baseline_norm)
        if baseline_len == 0:
            return None
        for true_payload, false_payload in _BOOLEAN_PAIRS.get(family, ()):
            true_probe = await self._send(client, context.mutate(ref, true_payload))
            false_probe = await self._send(client, context.mutate(ref, false_payload))
            if true_probe is None or false_probe is None:
                continue
            if true_probe.status_code != false_probe.status_code:
                continue
            if true_probe.status_code >= 500:
                continue
            true_norm = _normalise_pair(
                true_probe.text or "", (ref.value, true_payload, false_payload)
            )
            false_norm = _normalise_pair(
                false_probe.text or "", (ref.value, true_payload, false_payload)
            )
            if true_norm == false_norm:
                continue
            # A boolean SQL predicate that is TRUE returns the normal result
            # set; the FALSE branch returns fewer rows or an empty page. A
            # longer FALSE response is the signature of a search field that
            # simply echoes an invalid value or renders a validation message,
            # not of a boolean injection. Error-based SQLi is handled above by
            # the error-signature path, so do not accept a longer FALSE page
            # here: that heuristic produced false positives on the Benchmark's
            # parameter-enumeration safe cases.
            if len(false_norm) >= len(true_norm):
                continue
            # A login or lookup page can be short: a 50-byte difference is
            # meaningful there even though it is noise on a 200 KB listing.
            # Keep a floor and a percentage so both shapes work without
            # treating tiny dynamic differences as injection.
            threshold = max(40, int(min(len(true_norm), len(false_norm)) * 0.08))
            if abs(len(true_norm) - len(false_norm)) <= threshold:
                continue
            # At least one branch must resemble the baseline after the
            # injected values are removed; otherwise this is ordinary search
            # result variation, not a TRUE/FALSE SQL predicate.
            near = max(80, int(baseline_len * 0.05))
            if min(
                abs(len(true_norm) - baseline_len),
                abs(len(false_norm) - baseline_len),
            ) > near:
                continue
            return (
                true_payload,
                true_probe,
                (
                    f"paired TRUE/FALSE responses differ: "
                    f"TRUE={len(true_norm)}B, FALSE={len(false_norm)}B, "
                    f"baseline={baseline_len}B"
                ),
            )
        return None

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
        reflected = payload if payload in body else _xss_raw_tag(body, token)
        if not reflected:
            return None
        if reflected in baseline_body or reflected in control_body:
            return None
        if "html" not in content_type:
            return None
        if html.escape(reflected) == reflected:
            return None
        if reflected == payload:
            return "payload reflected unencoded in an HTML response"
        return "payload tag reflected unencoded after truncation/reformatting"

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
        lowered = body.casefold()
        signature = next(
            (item for item in _LFI_MARKERS if item in lowered),
            None,
        )
        if (
            not signature
            or signature in baseline_body.casefold()
            or signature in control_body.casefold()
        ):
            return None
        return f"file contents returned only for the traversal probe ({signature})"

    if family == "cmdi":
        marker = _cmdi_marker(payload)
        if not marker or marker not in body or marker in baseline_body or marker in control_body:
            return None
        return f"command output marker '{marker}' returned only for the probe"

    if family == "ldap":
        signature = next((pattern for pattern in _LDAP_ERROR_PATTERNS if re.search(pattern, body, re.I)), None)
        if not signature:
            return None
        if re.search(signature, baseline_body, re.I) or re.search(signature, control_body, re.I):
            return None
        return f"LDAP error signature matched ({signature})"

    if family == "xpath":
        signature = next((pattern for pattern in _XPATH_ERROR_PATTERNS if re.search(pattern, body, re.I)), None)
        if not signature:
            return None
        if re.search(signature, baseline_body, re.I) or re.search(signature, control_body, re.I):
            return None
        return f"XPath error signature matched ({signature})"

    if family == "open_redirect":
        location = probe.headers.get("location") or ""
        if probe.status_code in (301, 302, 303, 307, 308) and f"nyx-{token}" in location:
            return f"redirect Location points at the canary host ({location})"
        if f"nyx-{token}.invalid" in body and f"nyx-{token}.invalid" not in control_body:
            return "canary redirect URL reflected in the response body"
        return None
    return None


def _xss_raw_tag(body: str, token: str) -> str | None:
    """Return a reflected executable tag even when the full payload changed.

    The Benchmark has handlers that replace the last character or pass the value
    through ``String.format``; an exact-payload match misses those reflections.
    The unique token still has to sit inside a raw ``<svg``/``<img``/``<script``
    tag, so ordinary escaped text does not become a finding.
    """
    marker = f"nyx{token}"
    match = re.search(
        rf"<(?:svg|img|script)\b[^>]*{re.escape(marker)}[^>]*>?",
        body,
        re.IGNORECASE,
    )
    return match.group(0) if match else None


def _has_independent_signal(family: str, probe: httpx.Response, token: str) -> bool:
    """A confirmed finding needs more than one family-specific anomaly.

    Reflection alone is firm, not confirmed: the browser may still encode it.
    An evaluated template or a real redirect is a direct effect and counts as
    confirmed.
    """
    if family in ("ssti", "lfi", "open_redirect", "cmdi", "ldap", "xpath"):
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
        "cmdi": "Never build shell commands from input. Use an argument array and an allowlist.",
        "ldap": "Escape LDAP filter metacharacters and use a fixed filter template.",
        "xpath": "Use parameterised XPath queries and do not concatenate input.",
    }.get(family, "Validate and encode the affected input on the server.")


def _cmdi_marker(payload: str) -> str | None:
    if "uname" in payload:
        return "Linux"
    if "where cmd" in payload:
        return "cmd.exe"
    if "& ver" in payload:
        return "Microsoft Windows"
    if payload.strip().startswith("& whoami"):
        return "nt authority"
    if "id" in payload and ("|" in payload or ";" in payload or "&&" in payload or "$(" in payload or "`" in payload):
        return "uid="
    if "expr 937 + 3" in payload:
        return "940"
    if "937" in payload or "printf" in payload:
        return "2811"
    return None


def _normalise_pair(text: str, values: tuple[str, ...]) -> str:
    """Remove reflected probe values so only structural output remains."""
    for value in sorted((value for value in values if value), key=len, reverse=True):
        text = text.replace(value, "[input]")
    return re.sub(r"\s+", " ", text).strip()
