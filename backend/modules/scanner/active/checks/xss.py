import httpx
from modules.scanner.base_check import BaseCheck, CheckResult


XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "\" onmouseover=alert(1) \"",
    "javascript:alert(1)",
    "<svg onload=alert(1)>",
    "'; alert(1); '",
]


class XssCheck(BaseCheck):
    name = "active_xss"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            for param in target_params:
                for payload in XSS_PAYLOADS:
                    modified = self._inject_payload(base_request, param, payload)
                    try:
                        resp = await client.request(**modified)
                        # A raw match is necessary but not sufficient: several
                        # safe OWASP cases reflect escaped text or a JS string
                        # without an HTML execution context. Only markup/event
                        # payloads count; a bare "javascript:" string in text
                        # is not executable by itself.
                        executable = "<" in payload or "onerror=" in payload or "onmouseover=" in payload
                        if (
                            executable
                            and payload in resp.text
                            and "text/html" in (resp.headers.get("content-type", ""))
                        ):
                            results.append(CheckResult(
                                triggered=True,
                                severity="high",
                                title="Reflected XSS detected",
                                description=f"Parameter '{param}' reflects unsanitized input.",
                                evidence=f"Payload: {payload}\nStatus: {resp.status_code}",
                                remediation="Encode output based on context (HTML entity, JS string, URL encoding). Use Content-Security-Policy.",
                                cwe="CWE-79",
                                param=param,
                            ))
                    except Exception:
                        continue
        return results

    def _inject_payload(self, base: dict, param: str, payload: str) -> dict:
        import copy
        import urllib.parse
        req = copy.deepcopy(base)
        parsed = urllib.parse.urlparse(req["url"])
        params = dict(urllib.parse.parse_qsl(parsed.query))
        params[param] = payload
        req["url"] = parsed._replace(query=urllib.parse.urlencode(params)).geturl()
        return req
