"""Weak-randomness detection from observable HTTP responses.

Two signals are accepted, both conservative:

* a response that explicitly reports a non-cryptographic RNG in a security
  context (the OWASP Benchmark prints ``Weak Randomness Test
  java.util.Random.nextFloat() executed``);
* a weak RNG name within a short window of a token/session/cookie/password
  marker.

A page that merely ships ``Math.random()`` in an animation script is not a
finding, and a response that mentions ``SecureRandom`` is never flagged.
"""
from __future__ import annotations

import re

import httpx

from modules.scanner.base_check import BaseCheck, CheckResult

_WEAK_MARKER = re.compile(
    r"java\.util\.Random|java\.lang\.Math\.random|Math\.random\s*\(|"
    r"\bnew\s+Random\s*\(|random\.(?:random|randint|choice|randrange)\s*\(|"
    r"\bmt_rand\s*\(",
    re.IGNORECASE,
)
_SAFE_MARKER = re.compile(
    r"SecureRandom|secrets\.|os\.urandom|SystemRandom|randomBytes|"
    r"gen_random_bytes|UUID\.randomUUID",
    re.IGNORECASE,
)
_EXPLICIT_DIAGNOSTIC = re.compile(
    r"(?:Weak Randomness Test|Randomness Test)[^<]{0,200}", re.IGNORECASE
)
_SECURITY_CONTEXT = re.compile(
    r"token|secret|session|cookie|remember|csrf|otp|nonce|password|reset|"
    r"auth|api[_-]?key",
    re.IGNORECASE,
)


class WeakRandomnessCheck(BaseCheck):
    name = "active_weak_random"

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        request = _request(base_request)
        try:
            async with httpx.AsyncClient(
                verify=False, timeout=10, follow_redirects=False
            ) as client:
                response = await client.request(**request)
        except Exception:
            return []

        body = response.text or ""
        # Remember-me servlets create the cookie on the first visit and only
        # print the RNG diagnostic when the cookie comes back. A single probe
        # would miss every one of those cases.
        if not _WEAK_MARKER.search(body) and _first_cookie_name(response):
            try:
                retry = await client.request(**request)
            except Exception:
                retry = None
            if retry is not None:
                response = retry
                body = response.text or ""
        weak = _WEAK_MARKER.search(body)
        if not weak or _SAFE_MARKER.search(body):
            return []

        start = max(0, weak.start() - 200)
        end = min(len(body), weak.end() + 200)
        window = body[start:end]
        diagnostic = _EXPLICIT_DIAGNOSTIC.search(window)
        if not diagnostic and not _SECURITY_CONTEXT.search(window):
            return []

        cookie = _first_cookie_name(response)
        return [
            CheckResult(
                triggered=True,
                severity="medium",
                title="Weak randomness used for a security value",
                description=(
                    "The response reports a non-cryptographic random generator "
                    "near a token, session or cookie value. Predictable values "
                    "can be guessed or replayed."
                ),
                evidence=(
                    f"RNG marker: {weak.group(0)}\n"
                    f"Context: {window.strip()[:300]}\n"
                    f"Status: {response.status_code}"
                ),
                remediation=(
                    "Use a CSPRNG (SecureRandom, secrets/os.urandom, "
                    "crypto.randomBytes) for tokens, session IDs and reset codes."
                ),
                cwe="CWE-330",
                param=cookie,
                location="cookie" if cookie else None,
                confidence="firm",
                metadata={
                    "rng_marker": weak.group(0),
                    "diagnostic": bool(diagnostic),
                },
            )
        ]


def _request(base: dict) -> dict:
    headers = {
        key: value
        for key, value in (base.get("headers") or {}).items()
        if key.lower() not in {"content-length", "host", "connection"}
    }
    request = {
        "method": str(base.get("method") or "GET").upper(),
        "url": base.get("url", ""),
        "headers": headers,
    }
    content = base.get("content")
    if content is None:
        content = base.get("body")
    if content is not None:
        request["content"] = content.encode() if isinstance(content, str) else content
    return request


def _first_cookie_name(response: httpx.Response) -> str | None:
    headers = getattr(response, "headers", {}) or {}
    cookies: list[str] = []
    if hasattr(headers, "get_list"):
        cookies = headers.get_list("set-cookie")
    elif isinstance(headers, dict):
        raw = headers.get("set-cookie") or headers.get("Set-Cookie")
        if raw:
            cookies = raw if isinstance(raw, list) else [raw]
    for cookie in cookies:
        name = cookie.split("=", 1)[0].strip()
        if name:
            return name
    return None
