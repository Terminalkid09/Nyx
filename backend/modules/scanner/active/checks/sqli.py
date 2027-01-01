"""Error-based SQL injection detection.

Deliberately limited to *error* signatures and a small status differential.
Blind/time-based detection lives in ``active_sqli_blind`` and
``active_time_blind``, which calibrate a baseline before drawing conclusions.

The check tests both the input *value* and, when the request exposes it, the
input *name*. Some applications use a parameter name as a lookup key or a
column selector; a value-only probe never reaches that sink. A benign control
is sent for every mode, so a page that already fails on an unusual name is not
reported.
"""
from __future__ import annotations

import copy
import re

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

SQLI_ERROR_PATTERNS = [
    (r"you have an error in your sql syntax", "MySQL"),
    (r"ORA-\d{5}", "Oracle"),
    (r"pg_query\(\): Query failed", "PostgreSQL"),
    (r"Microsoft OLE DB Provider for SQL Server", "MSSQL"),
    (r"sqlite3\.OperationalError", "SQLite"),
    # Juice Shop and other SQLite services return the raw driver prefix in an
    # HTML error page (e.g. SQLITE_ERROR: near "UNION": syntax error), not the
    # Python sqlite3 exception name.
    (r"SQLITE_ERROR", "SQLite"),
    (r"SQLITE_CONSTRAINT", "SQLite"),
    (r"Unclosed quotation mark after", "MSSQL"),
    (r"quoted string not properly terminated", "Oracle"),
    (r"SQLSTATE\[", "PDO"),
    (r"SQLSyntaxErrorException", "HSQLDB"),
]

# No destructive statements (DROP/DELETE/UPDATE) and no time-based payloads:
# an error signature cannot be produced by a benign slow response.
SQLI_PAYLOADS = [
    "'",
    "''",
    "1' OR '1'='1",
    "1'' OR 1=1--",
    "1' OR '1'='1' --",
    "1' AND 1=1--",
    "1' AND 1=2--",
    "1 UNION SELECT NULL--",
    "1' UNION SELECT NULL, NULL--",
    "1' ORDER BY 100--",
    "1' AND extractvalue(1,concat(0x7e,version()))--",
    "1 AND 1=CAST((SELECT version()) AS int)--",
]


class SQLiCheck(BaseCheck):
    name = "active_sqli"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            baseline = await _send(client, base_request)
            baseline_text = baseline.text if baseline is not None else ""
            baseline_status = baseline.status_code if baseline is not None else 0

            for param in target_params:
                for mode in ("value", "name"):
                    finding = await self._probe_mode(
                        client,
                        base_request,
                        param,
                        mode,
                        baseline_text,
                        baseline_status,
                    )
                    if finding:
                        results.append(finding)
                        break
        return results

    async def _probe_mode(
        self,
        client: httpx.AsyncClient,
        base_request: dict,
        param: str,
        mode: str,
        baseline_text: str,
        baseline_status: int,
    ) -> CheckResult | None:
        control_value = "nyxcontrol"
        control_req = _inject(base_request, param, control_value, mode)
        if control_req is None:
            return None
        control = await _send(client, control_req)
        if control is None:
            return None
        # A control that already errors means this input cannot distinguish a
        # probe from ordinary application behaviour.
        if control.status_code >= 500:
            return None

        for payload in cap_payloads(SQLI_PAYLOADS):
            modified = _inject(base_request, param, payload, mode)
            if modified is None:
                continue
            resp = await _send(client, modified)
            if resp is None:
                continue
            db_type = _signature(resp.text, baseline_text, control.text)
            if db_type is None and _auth_bypass(control, resp):
                # A login endpoint that rejects the benign control with 401/403
                # and returns an authenticated token for a quote payload is a
                # real SQL injection (authentication bypass), even when the
                # driver never renders an error. Require an auth marker in the
                # probe and none in the control so a plain 200 page cannot be
                # mistaken for a bypass.
                db_type = "authentication bypass (401/403 -> 200)"
            if db_type is None and mode == "name" and baseline_status < 500:
                # A name that turns a successful page into a 500 is a real
                # signal only for the name mode: a normal value probe with a
                # quote is too easy to reject in application code.
                if resp.status_code >= 500 and control.status_code < 500:
                    db_type = "status differential"
            if db_type is None:
                continue
            location = _location(base_request, param, mode)
            return CheckResult(
                triggered=True,
                severity="high",
                title=f"SQL Injection detected ({db_type})",
                description=(
                    f"The {mode} of input '{param}' is vulnerable to SQL "
                    "injection."
                ),
                evidence=(
                    f"Injection point: {mode} ({location})\n"
                    f"Payload: {payload}\n"
                    f"Signal: {db_type}\n"
                    f"Status: {resp.status_code} "
                    f"(control {control.status_code}, baseline {baseline_status})\n"
                    f"Response snippet: {(resp.text or '')[:300]}"
                ),
                remediation="Use parameterised queries / prepared statements.",
                cwe="CWE-89",
                param=param,
                location=location,
                payload=payload,
                confidence="confirmed" if db_type != "status differential" else "firm",
            )
        return None


AUTH_MARKER = re.compile(
    r'"(?:token|access_token|accessToken|session|sessionid|authenticated|jwt)"\s*:',
    re.IGNORECASE,
)


def _auth_bypass(control, probe) -> bool:
    """A rejected control that becomes an authenticated response for a payload."""
    if control is None or control.status_code not in (401, 403):
        return False
    if probe.status_code != 200:
        return False
    probe_body = probe.text or ""
    control_body = control.text or ""
    if not AUTH_MARKER.search(probe_body):
        return False
    if AUTH_MARKER.search(control_body):
        return False
    return True


def _signature(text: str, baseline_text: str, control_text: str) -> str | None:
    # The benign control is the reference: a database error that the control
    # already produces is application behaviour, not evidence. The untouched
    # baseline is not used here because some endpoints always render an error
    # page; only the control proves the payload changed the outcome.
    for pattern, name in SQLI_ERROR_PATTERNS:
        if not re.search(pattern, text or "", re.IGNORECASE):
            continue
        if re.search(pattern, control_text or "", re.IGNORECASE):
            continue
        return name
    return None


def _inject(base: dict, param: str, payload: str, mode: str) -> dict | None:
    if mode == "name":
        request, location = inject_param_name(base, param, payload)
        return request if location else None
    request, _ = inject_param(base, param, payload)
    return request


def _location(base: dict, param: str, mode: str) -> str:
    if mode == "name":
        request, location = inject_param_name(base, param, "nyxcontrol")
        return location or "query"
    request, location = inject_param(base, param, "nyxcontrol")
    return location or "query"


async def _send(client: httpx.AsyncClient, request: dict):
    try:
        return await client.request(**_request_args(request))
    except Exception:
        return None


def _request_args(base: dict) -> dict:
    headers = {
        key: value
        for key, value in (base.get("headers") or base.get("request_headers") or {}).items()
        if key.lower() not in {"content-length", "host", "connection"}
    }
    method = str(base.get("method") or "GET").upper()
    args = {
        "method": method,
        "url": base.get("url", ""),
        "headers": headers,
    }
    if method not in {"GET", "HEAD"}:
        content = base.get("content")
        if content is None:
            content = base.get("body")
        if content is None:
            content = base.get("request_body")
        if content is not None:
            args["content"] = content.encode() if isinstance(content, str) else content
    return args


def _differential(resp, control, payload: str, control_value: str) -> bool:
    """Kept for callers/tests; the check no longer reports bare length changes."""
    if control is None:
        return False
    if resp.status_code >= 500 and control.status_code < 500:
        return True
    return False
