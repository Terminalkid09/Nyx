"""Reflected XSS detection across query, form, cookie, header and JSON inputs.

Payloads are sent with a trailing padding byte and the *core* payload is
matched in the response. Applications that trim or overwrite the last
character of an input (a common server-side normalisation) still return the
executable markup; requiring the exact padded string would miss them.

Value and name injection are both tested. The name mode covers handlers that
use the parameter name as the value they write into the page; a value-only
probe never reaches that sink.
"""
from __future__ import annotations

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    '" onmouseover=alert(1) "',
    "<svg onload=alert(1)>",
    "'; alert(1); '",
]

# One extra character survives a trim/replace of the last byte. The core is
# what the browser would execute, so that is what the response must contain.
PADDING = "X"


class XssCheck(BaseCheck):
    name = "active_xss"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            for param in target_params:
                for mode in ("value", "name"):
                    for payload in cap_payloads(XSS_PAYLOADS):
                        executable = (
                            "<" in payload
                            or "onerror=" in payload
                            or "onmouseover=" in payload
                        )
                        if not executable:
                            continue
                        request, location = _inject(
                            base_request, param, payload + PADDING, mode
                        )
                        if request is None:
                            continue
                        try:
                            response = await client.request(**_request_args(request))
                        except Exception:
                            continue
                        content_type = (
                            response.headers.get("content-type") or ""
                        ).lower()
                        if (
                            payload in (response.text or "")
                            and "html" in content_type
                        ):
                            results.append(
                                CheckResult(
                                    triggered=True,
                                    severity="high",
                                    title="Reflected XSS detected",
                                    description=(
                                        f"The {mode} of input '{param}' reflects "
                                        "unsanitized input into an HTML response."
                                    ),
                                    evidence=(
                                        f"Injection point: {mode} ({location})\n"
                                        f"Payload: {payload + PADDING}\n"
                                        f"Status: {response.status_code}"
                                    ),
                                    remediation=(
                                        "Encode output based on context (HTML entity, "
                                        "JS string, URL encoding). Use a "
                                        "Content-Security-Policy as defense in depth."
                                    ),
                                    cwe="CWE-79",
                                    param=param,
                                    location=location,
                                    payload=payload + PADDING,
                                    confidence="firm",
                                )
                            )
                            break
        return results


def _inject(base: dict, param: str, payload: str, mode: str) -> tuple[dict | None, str]:
    if mode == "name":
        request, location = inject_param_name(base, param, payload)
        return (request, location) if location else (None, "")
    request, location = inject_param(base, param, payload)
    return request, location


def _request_args(base: dict) -> dict:
    headers = {
        key: value
        for key, value in (base.get("headers") or base.get("request_headers") or {}).items()
        if key.lower() not in {"content-length", "host", "connection"}
    }
    method = str(base.get("method") or "GET").upper()
    args = {"method": method, "url": base.get("url", ""), "headers": headers}
    if method not in {"GET", "HEAD"}:
        content = base.get("content")
        if content is None:
            content = base.get("body")
        if content is None:
            content = base.get("request_body")
        if content is not None:
            args["content"] = content.encode() if isinstance(content, str) else content
    return args
