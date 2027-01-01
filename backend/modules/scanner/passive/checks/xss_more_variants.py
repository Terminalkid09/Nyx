import json
import re
from urllib.parse import parse_qs, urlparse

from modules.scanner.base_check import BaseCheck, CheckResult


class XssMoreVariantsCheck(BaseCheck):
    name = "xss_more_variants"

    async def run(self, event: dict, request_data: dict) -> list[CheckResult]:
        results = []
        body = event.get("response_body", "") or ""
        if not body:
            return results

        xss_patterns = [
            (r"<script[^>]*>.*?</script>", "Script tag injection"),
            (r"onerror\s*=\s*['\"]?[^'\"\s>]+", "onerror event handler"),
            (r"onload\s*=\s*['\"]?[^'\"\s>]+", "onload event handler"),
            (r"onfocus\s*=\s*['\"]?[^'\"\s>]+", "onfocus event handler"),
            (r"onmouseover\s*=\s*['\"]?[^'\"\s>]+", "onmouseover event handler"),
            (r"onsubmit\s*=\s*['\"]?[^'\"\s>]+", "onsubmit event handler"),
            (r"src\s*=\s*[\"']javascript:", "src=javascript: XSS"),
            (r"src\s*=\s*[\"']data:", "src=data: XSS"),
            (r"href\s*=\s*[\"']vbscript:", "vbscript: XSS in href"),
            (r"href\s*=\s*[\"']javascript:", "javascript: XSS in href"),
            (r"expression\s*\(", "CSS expression() XSS"),
            (r"import\s*\([\"']javascript:", "import() with javascript: XSS"),
            (r"<svg\s+[^>]*onload\s*=", "SVG onload XSS"),
            (r"<math\s+[^>]*onload\s*=", "MathML onload XSS"),
            (r"<iframe\s+[^>]*srcdoc\s*=", "iframe srcdoc XSS"),
        ]
        values = _request_values(event)
        if not values:
            return results
        for pattern, desc in xss_patterns:
            if re.search(pattern, body) and any(value in body for value in values):
                results.append(CheckResult(
                    triggered=True,
                    severity="high",
                    title="XSS variant detected",
                    description=f"{desc} found in response. This XSS variant may execute in the browser.",
                    evidence=f"Pattern: {pattern}\nResponse snippet: {body[:500]}",
                    remediation="Encode output based on context. Use Content-Security-Policy. Validate and sanitize all user input.",
                    cwe="CWE-79",
                ))
                break
        return results


def _request_values(event: dict) -> list[str]:
    """Values the client actually sent, so an existing page script is not XSS."""
    values: list[str] = []
    parsed = urlparse(str(event.get("url", "")))
    for items in parse_qs(parsed.query).values():
        values.extend(items)
    body = str(event.get("request_body", "") or "")
    if body:
        try:
            document = json.loads(body)
        except (TypeError, ValueError):
            document = None
        if isinstance(document, dict):
            values.extend(str(value) for value in document.values() if isinstance(value, str))
        else:
            for items in parse_qs(body).values():
                values.extend(items)
    return [value for value in values if len(value) >= 8]
