import re
from urllib.parse import parse_qs, urlparse

from modules.scanner.base_check import BaseCheck, CheckResult


class SqliBooleanIndicatorsCheck(BaseCheck):
    name = "sqli_boolean_indicators"

    async def run(self, event: dict, request_data: dict) -> list[CheckResult]:
        results = []
        body = event.get("response_body", "") or event.get("body", "") or ""
        url = str(event.get("url", ""))
        request_body = str(event.get("request_body", "") or "")
        if not body:
            return results
        # A passive finding needs a request input. Without one, the body is
        # just page copy and strings such as "true/false" mean nothing.
        if not parse_qs(urlparse(url).query) and not request_body.strip():
            return results
        patterns = [
            (r"\b1\s*=\s*1\b[\s\S]{0,200}\b1\s*=\s*2\b|\b1\s*=\s*2\b[\s\S]{0,200}\b1\s*=\s*1\b", "Boolean conditional test visible"),
            (r"'\s*(?:AND|OR)\s+\d+\s*=\s*\d+\s*(?:--|#)", "Boolean condition with SQL comment"),
        ]
        for pattern, desc in patterns:
            if re.search(pattern, body, re.IGNORECASE):
                results.append(CheckResult(
                    triggered=True,
                    severity="high",
                    title="Boolean-Based Blind SQL Injection Indicators",
                    description="Response contains patterns suggesting boolean-based blind SQL injection via conditional comparisons (1=1 vs 1=2).",
                    evidence=f"Pattern: {pattern}\nBody snippet: {body[:500]}",
                    remediation="Use parameterised queries. Implement consistent responses regardless of query truth values.",
                    cwe="CWE-89",
                ))
                break

        return results
