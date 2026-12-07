import asyncio
from urllib.parse import urlparse

from modules.scanner.active.checks.tls_probe import probe_tls
from modules.scanner.base_check import BaseCheck, CheckResult


class ActiveWeakCiphersCheck(BaseCheck):
    name = "active_weak_ciphers"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results = []
        if urlparse(base_request.get("url", "")).scheme != "https":
            return results
        try:
            probe = await asyncio.to_thread(probe_tls, base_request.get("url", ""))
        except Exception:
            return results
        cipher_name = probe.cipher if probe else None
        if cipher_name:
            weak_ciphers = ['RC4', 'DES', '3DES', 'IDEA', 'SEED', 'CBC', 'EXPORT', 'NULL', 'ANON']
            for weak in weak_ciphers:
                if weak in cipher_name.upper():
                    results.append(CheckResult(
                        triggered=True,
                        severity="high",
                        title="Weak Cipher Suite Detected",
                        description=f"Server negotiated weak cipher: {cipher_name}. Weak ciphers like {weak} are vulnerable to attacks.",
                        evidence=f"Cipher: {cipher_name}",
                        remediation="Disable weak ciphers. Use only strong, modern cipher suites: TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256.",
                        cwe="CWE-326",
                    ))
                    break
        return results
