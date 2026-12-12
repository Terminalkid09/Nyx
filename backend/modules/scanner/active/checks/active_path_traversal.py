"""Path traversal confirmed by the application's own file response.

Many handlers do not return ``/etc/passwd``; they echo the resolved file path
or say that a file was opened/created. That is still an observable traversal:
the client-controlled ``..`` sequence survives into the file path shown by the
application, while the benign control does not. The check keeps a baseline and
a control so a page that always prints a path is not reported.

It is a firm finding, not a confirmed file read: the response proves the path
reached the file API, not that an arbitrary file was returned.
"""
from __future__ import annotations

import html
import re
import uuid

import httpx

from modules.scanner.active.inject import inject_param
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

# Deep forms first: a deployed application often sits well below the root.
TRAVERSAL_PAYLOADS = [
    r"..\..\..\..\..\..\..\..\..\..\windows\win.ini",
    r"../../../../../../../../../../etc/passwd",
    r"..\..\..\..\..\..\..\..\..\..\windows\system.ini",
    r"../../../../../../../../../../windows/win.ini",
    r"....//....//....//....//....//....//etc/passwd",
]

_FILE_CONTEXT = re.compile(
    r"\bfile\b|exists|write|written|beginning of|access to|"
    r"ready to write|file path|filename",
    re.IGNORECASE,
)


class PathTraversalCheck(BaseCheck):
    name = "active_path_traversal"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "cookie", "header"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        control_value = f"nyxpath{uuid.uuid4().hex[:8]}"
        try:
            async with httpx.AsyncClient(
                verify=False, timeout=10, follow_redirects=False
            ) as client:
                baseline = await client.request(**_request(base_request))
                if baseline.status_code >= 500:
                    return results
                if _traversal_signal(baseline.text or ""):
                    return results
                for param in target_params:
                    control_req, _ = inject_param(
                        base_request, param, control_value
                    )
                    control = await client.request(**_request(control_req))
                    if _traversal_signal(control.text or ""):
                        continue
                    for payload in cap_payloads(TRAVERSAL_PAYLOADS):
                        probe_req, location = inject_param(
                            base_request, param, payload
                        )
                        probe = await client.request(**_request(probe_req))
                        body = probe.text or ""
                        if probe.status_code >= 500 or not _traversal_signal(body):
                            continue
                        window = _context_window(html.unescape(body))
                        results.append(
                            CheckResult(
                                triggered=True,
                                severity="high",
                                title="Path traversal reflected in a file operation",
                                description=(
                                    f"The {location} input '{param}' put a "
                                    "client-controlled traversal sequence into "
                                    "a file path shown by the application. "
                                    "The benign control did not."
                                ),
                                evidence=(
                                    f"Location: {location}\n"
                                    f"Parameter: {param}\n"
                                    f"Payload: {payload}\n"
                                    f"Status: {probe.status_code}\n"
                                    f"Context: {window.strip()[:400]}"
                                ),
                                remediation=(
                                    "Canonicalise the path against an allow-list "
                                    "root, reject traversal sequences after "
                                    "decoding, and never concatenate user input "
                                    "into a filesystem path."
                                ),
                                cwe="CWE-22",
                                param=param,
                                location=location,
                                payload=payload,
                                confidence="firm",
                                metadata={"control": control_value},
                            )
                        )
                        break
        except Exception:
            return results
        return results


def _traversal_signal(body: str) -> bool:
    """True when a decoded response contains traversal plus file context."""
    text = html.unescape(body)
    return ".." in text and bool(_FILE_CONTEXT.search(text))


def _context_window(text: str) -> str:
    index = text.find("..")
    if index < 0:
        return text[:400]
    return text[max(0, index - 180) : index + 300]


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
