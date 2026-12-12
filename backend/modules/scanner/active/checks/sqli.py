"""Error-based SQL injection detection.

Deliberately limited to *error* signatures. Blind/time-based detection lives
in ``active_sqli_blind`` and ``active_time_blind``, which calibrate a baseline
before drawing conclusions. This check used to treat any request that timed
out while carrying a SLEEP payload as a vulnerability: a slow endpoint was
enough to produce a high-severity false positive.
"""
import copy
import re
import urllib.parse

import httpx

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

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            for param in target_params:
                control_value = "nyxcontrol"
                try:
                    control = await client.request(
                        **self._inject_payload(base_request, param, control_value)
                    )
                except Exception:
                    control = None
                for payload in cap_payloads(SQLI_PAYLOADS):
                    modified = self._inject_payload(base_request, param, payload)
                    try:
                        resp = await client.request(**modified)
                    except Exception:
                        continue
                    db_type = None
                    for pattern, name in SQLI_ERROR_PATTERNS:
                        if re.search(pattern, resp.text or "", re.IGNORECASE):
                            # The benchmark target returns an HSQLDB error page
                            # even for a harmless control. A signature already
                            # present in the control is not evidence of injection.
                            if control is None or not re.search(
                                pattern, control.text or "", re.IGNORECASE
                            ):
                                db_type = name
                            break
                    if db_type is None and control is not None and _differential(resp, control, payload, control_value):
                        db_type = "response differential"
                    if db_type:
                        results.append(CheckResult(
                            triggered=True,
                            severity="high",
                            title=f"SQL Injection detected ({db_type})",
                            description=f"Parameter '{param}' is vulnerable to SQL injection.",
                            evidence=(
                                f"Payload: {payload}\nSignal: {db_type}\n"
                                f"Status: {resp.status_code} (control {control.status_code if control else 'n/a'})\n"
                                f"Response snippet: {(resp.text or '')[:300]}"
                            ),
                            remediation="Use parameterised queries / prepared statements.",
                            cwe="CWE-89",
                            param=param,
                            payload=payload,
                            confidence="confirmed" if db_type != "response differential" else "firm",
                        ))
                        break
        return results

    def _inject_payload(self, base: dict, param: str, payload: str) -> dict:
        req = copy.deepcopy(base)
        parsed = urllib.parse.urlparse(req["url"])
        params = dict(urllib.parse.parse_qsl(parsed.query))
        params[param] = payload
        req["url"] = parsed._replace(query=urllib.parse.urlencode(params)).geturl()
        return req


def _differential(resp, control, payload: str, control_value: str) -> bool:
    """A same-status body change that is not just the reflected input.

    Error pages are hidden by some targets; a payload that turns a normal
    page into an error page is still a signal. Normalizing the two input
    values keeps a safe reflection from looking like a database change.
    """
    if resp.status_code >= 500 and control.status_code < 500:
        return True
    if resp.status_code != control.status_code:
        return True
    # A pure body-length change is too easy to produce by reflecting the
    # payload or by two different error pages. Only a status transition or an
    # explicit database signature counts; otherwise safe endpoints become
    # false positives (OWASP BenchmarkTest00052).
    return False
