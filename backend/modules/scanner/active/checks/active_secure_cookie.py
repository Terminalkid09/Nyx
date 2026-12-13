"""Cookie transport checks missing from the original active scan."""
from __future__ import annotations

import httpx

from modules.scanner.base_check import BaseCheck, CheckResult


class SecureCookieCheck(BaseCheck):
    name = "active_secure_cookie"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        # The scanner normalises the captured event before checks run: `body`
        # is already `content`. Reading only the legacy keys sent a stream-input
        # POST with an empty body, so the servlet never set the vulnerable
        # cookie.
        content = base_request.get("content")
        if content is None:
            content = base_request.get("body")
        if content is None:
            content = base_request.get("request_body")
        try:
            async with httpx.AsyncClient(verify=False, timeout=10) as client:
                response = await client.request(
                    method=base_request.get("method", "GET"),
                    url=base_request["url"],
                    headers=base_request.get("headers") or base_request.get("request_headers") or {},
                    content=content,
                )
        except Exception:
            return []

        findings: list[CheckResult] = []
        for cookie in response.headers.get_list("set-cookie"):
            name = cookie.split("=", 1)[0].strip()
            attributes = {
                part.strip().lower().split("=", 1)[0]
                for part in cookie.split(";")[1:]
                if part.strip()
            }
            if "secure" not in attributes:
                findings.append(CheckResult(
                    triggered=True,
                    severity="medium",
                    title="Cookie without Secure flag",
                    description=f"Cookie '{name}' is sent without the Secure attribute.",
                    evidence=cookie[:300],
                    remediation="Set the Secure attribute on every cookie that carries a session or user state.",
                    cwe="CWE-614",
                    param=name,
                    confidence="firm",
                ))
        return findings
