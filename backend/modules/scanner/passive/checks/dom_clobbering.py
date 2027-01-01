import re
from modules.scanner.base_check import BaseCheck, CheckResult


class DomClobberingCheck(BaseCheck):
    name = "dom_clobbering"

    async def run(self, event: dict, request_data: dict) -> list[CheckResult]:
        results = []
        body = event.get("response_body", "") or ""
        if not body:
            return results

        dom_clobber_patterns = [
            (r"<a\s+[^>]*id\s*=\s*[\"']([^\"']+)[\"'][^>]*>", "Anchor tag with id (DOM clobbering)"),
            (r"<img\s+[^>]*id\s*=\s*[\"']([^\"']+)[\"'][^>]*>", "Image tag with id (DOM clobbering)"),
            (r"<form\s+[^>]*name\s*=\s*[\"']([^\"']+)[\"']", "Form with name attribute (DOM clobbering)"),
            (r"<embed\s+[^>]*name\s*=\s*[\"']([^\"']+)[\"']", "Embed with name attribute (DOM clobbering)"),
            (r"<object\s+[^>]*name\s*=\s*[\"']([^\"']+)[\"']", "Object with name attribute (DOM clobbering)"),
        ]
        # An id/name is normal HTML. DOM clobbering needs a script that reads
        # the element as a global; without that reference the element is inert.
        if not re.search(r"<script\b", body, re.IGNORECASE):
            return results
        for pattern, desc in dom_clobber_patterns:
            match = re.search(pattern, body, re.IGNORECASE)
            if not match:
                continue
            name = re.escape(match.group(1))
            used_as_global = re.search(
                rf"(?:window|document|globalThis)\s*\.\s*{name}\b|\b{name}\s*(?:=|\|\||&&)",
                body,
            )
            if not used_as_global:
                continue
            results.append(CheckResult(
                triggered=True,
                severity="medium",
                title="DOM clobbering detected",
                description=f"{desc} found and referenced as a global by inline script.",
                evidence=(
                    f"Pattern: {pattern}\nElement name: {match.group(1)}\n"
                    f"Response snippet: {body[:500]}"
                ),
                remediation="Use strict variable scoping. Avoid relying on global DOM elements as variables. Use Content-Security-Policy to restrict inline scripts.",
                cwe="CWE-79",
            ))
            break
        return results
