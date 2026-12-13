import re
from modules.scanner.base_check import BaseCheck, CheckResult


class CacheStaticDynamicCheck(BaseCheck):
    name = "cache_static_dynamic"

    async def run(self, event: dict, request_data: dict) -> list[CheckResult]:
        results = []
        body = event.get("response_body", "") or event.get("body", "") or ""
        headers = event.get("headers", {}) or {}
        headers_lower = {k.lower(): str(v) for k, v in headers.items()}

        if not body:
            return results
        patterns = [
            (r"\.(js|css|png|jpg|gif|ico)\?.*\d{10,}", "Static asset with cache-busting"),
        ]
        for pattern, desc in patterns:
            if re.search(pattern, body, re.IGNORECASE):
                results.append(CheckResult(
                    triggered=True,
                    severity="info",
                    title="Static assets use cache-busting query strings",
                    description="The page references static assets with cache-busting query parameters. This is a normal cache strategy, not evidence of cache poisoning by itself.",
                    evidence=f"Pattern: {pattern}\nBody snippet: {body[:500]}",
                    remediation="No action required by itself; verify the Cache-Control policy for each static asset.",
                    cwe="CWE-525",
                ))
                break

        return results
