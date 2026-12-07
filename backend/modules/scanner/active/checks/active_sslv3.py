import asyncio
from urllib.parse import urlparse

from modules.scanner.active.checks.tls_probe import probe_tls
from modules.scanner.base_check import BaseCheck, CheckResult


class ActiveSslv3Check(BaseCheck):
    name = "active_sslv3"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        if urlparse(base_request.get("url", "")).scheme != "https":
            return results
        try:
            probe = await asyncio.to_thread(probe_tls, base_request.get("url", ""))
        except Exception:
            return results
        if probe is None:
            return results
        version = probe.version
        if version and "SSLv3" in version:
            results.append(CheckResult(
                triggered=True,
                severity="high",
                title="SSLv3 Support Detected",
                description="Server supports SSLv3 which is severely vulnerable to the POODLE attack.",
                evidence=f"Negotiated version: {version}",
                remediation="Disable deprecated protocols. Support only TLSv1.2 and TLSv1.3.",
                cwe="CWE-326",
            ))
        return results
