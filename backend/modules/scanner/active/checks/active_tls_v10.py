import asyncio
from urllib.parse import urlparse

from modules.scanner.active.checks.tls_probe import probe_tls
from modules.scanner.base_check import BaseCheck, CheckResult


class ActiveTlsV10Check(BaseCheck):
    name = "active_tls_v10"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        if urlparse(base_request.get("url", "")).scheme != "https":
            return results
        try:
            # Blocking socket: keep it off the event loop so the scan deadline
            # can fire and other requests stay responsive.
            probe = await asyncio.to_thread(probe_tls, base_request.get("url", ""))
        except Exception:
            return results
        if probe is None:
            return results
        version = probe.version
        if version and "TLSv1.0" in version:
            results.append(CheckResult(
                triggered=True,
                severity="medium",
                title="TLSv1.0 Support Detected",
                description="Server supports TLSv1.0 protocol which is deprecated and vulnerable to multiple attacks including BEAST and POODLE.",
                evidence=f"Negotiated version: {version}",
                remediation="Disable deprecated protocols. Support only TLSv1.2 and TLSv1.3.",
                cwe="CWE-326",
            ))
        return results
