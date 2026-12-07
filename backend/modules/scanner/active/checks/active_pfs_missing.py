import asyncio
from urllib.parse import urlparse

from modules.scanner.active.checks.tls_probe import probe_tls
from modules.scanner.base_check import BaseCheck, CheckResult


class ActivePfsMissingCheck(BaseCheck):
    name = "active_pfs_missing"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        if urlparse(base_request.get("url", "")).scheme != "https":
            return results
        try:
            probe = await asyncio.to_thread(probe_tls, base_request.get("url", ""))
        except Exception:
            return results
        cipher_name = probe.cipher if probe else None
        if cipher_name and not any(kw in cipher_name for kw in ['ECDHE', 'DHE', 'EDH']):
            results.append(CheckResult(
                triggered=True,
                severity="medium",
                title="Missing Perfect Forward Secrecy",
                description=f"Server uses {cipher_name} without ECDHE/DHE key exchange. Session keys can be decrypted if the private key is compromised.",
                evidence=f"Cipher: {cipher_name}",
                remediation="Prioritize ECDHE and DHE cipher suites. Disable static RSA key exchange.",
                cwe="CWE-326",
            ))
        return results
