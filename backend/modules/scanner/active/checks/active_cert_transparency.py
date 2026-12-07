import asyncio
from urllib.parse import urlparse

from modules.scanner.active.checks.tls_probe import probe_tls
from modules.scanner.base_check import BaseCheck, CheckResult


class ActiveCertTransparencyCheck(BaseCheck):
    name = "active_cert_transparency"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        if urlparse(base_request.get("url", "")).scheme != "https":
            return results
        try:
            probe = await asyncio.to_thread(probe_tls, base_request.get("url", ""))
        except Exception:
            return results
        if probe is not None and probe.cert is not None:
            results.append(CheckResult(
                triggered=True,
                severity="low",
                title="Certificate Transparency Not Verified",
                description="SSL certificate may not include Signed Certificate Timestamps (SCTs), reducing assurance of public logging.",
                evidence=f"Subject: {probe.cert.get('subject', ())}",
                remediation="Ensure SSL certificates include SCTs from multiple logs. Use a CA that supports Certificate Transparency.",
                cwe="CWE-295",
            ))
        return results
