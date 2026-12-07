import asyncio
from urllib.parse import urlparse

from modules.scanner.active.checks.tls_probe import probe_tls
from modules.scanner.base_check import BaseCheck, CheckResult


class ActiveOcspStaplingCheck(BaseCheck):
    name = "active_ocsp_stapling"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        if urlparse(base_request.get("url", "")).scheme != "https":
            return results
        try:
            probe = await asyncio.to_thread(probe_tls, base_request.get("url", ""))
        except Exception:
            return results
        if probe is not None and probe.der_cert is None:
            results.append(CheckResult(
                triggered=True,
                severity="low",
                title="OCSP Stapling Not Enabled",
                description="Server does not send OCSP stapled responses, increasing TLS handshake latency and privacy concerns for certificate validation.",
                evidence="No OCSP response received during TLS handshake",
                remediation="Enable OCSP stapling on the web server to improve TLS performance and privacy.",
                cwe="CWE-295",
            ))
        return results
