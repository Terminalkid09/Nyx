"""Path traversal confirmed by the application's own file response.

Many handlers do not return ``/etc/passwd``; they echo the resolved file path,
say that a file was opened/created, or return the content of a known file. That
is still an observable traversal: the client-controlled ``..`` sequence
survives into the file path shown by the application, while the benign control
does not. The check keeps a baseline and a control so a page that always prints
a path is not reported.

Value and name injection are both tested. Handlers that use a parameter,
header or cookie *name* as a file name are only reachable through the name.

Short writable paths are tried before deep ``/etc/passwd`` paths: a write-only
sink often prints "ready to write" only when the target directory is writable,
and a path that climbs ten levels above the filesystem root usually is not.
"""
from __future__ import annotations

import html
import re
import uuid

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

# Deep forms first for read sinks; the short writable forms are generated per
# run and prepended below.
TRAVERSAL_PAYLOADS = [
    r"..\..\..\..\..\..\..\..\..\..\windows\win.ini",
    r"../../../../../../../../../../etc/passwd",
    r"..\..\..\..\..\..\..\..\..\..\windows\system.ini",
    r"../../../../../../../../../../windows/win.ini",
    r"....//....//....//....//....//....//etc/passwd",
]

_FILE_CONTEXT = re.compile(
    r"\bfile\b|exists|write|written|beginning of|access to|"
    r"ready to write|file path|filename|couldn't open",
    re.IGNORECASE,
)

# A read sink may return the file content without echoing the path. These
# markers are stable across Windows and Unix and are absent from the benign
# baseline/control of a normal page.
_FILE_MARKERS = (
    "[extensions]",
    "[fonts]",
    "for 16-bit app support",
    "root:x:0:0:",
)


class PathTraversalCheck(BaseCheck):
    name = "active_path_traversal"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        try:
            async with httpx.AsyncClient(
                verify=False, timeout=10, follow_redirects=False
            ) as client:
                baseline = await _send(client, base_request)
                if baseline is None or baseline.status_code >= 500:
                    return results
                baseline_text = baseline.text or ""
                if _traversal_signal(baseline_text) or _file_marker(baseline_text):
                    return results

                payloads = _payloads()
                for param in target_params:
                    for mode in ("value", "name"):
                        if mode == "name" and not _has_name(base_request, param):
                            continue
                        finding = await self._probe_mode(
                            client,
                            base_request,
                            param,
                            mode,
                            baseline,
                            baseline_text,
                            payloads,
                        )
                        if finding:
                            results.append(finding)
                            break
        except Exception:
            return results
        return results

    async def _probe_mode(
        self,
        client: httpx.AsyncClient,
        base_request: dict,
        param: str,
        mode: str,
        baseline: httpx.Response,
        baseline_text: str,
        payloads: list[str],
    ) -> CheckResult | None:
        control_value = f"nyxpath{uuid.uuid4().hex[:8]}"
        control_req = _inject(base_request, param, control_value, mode)
        if control_req is None:
            return None
        control = await _send(client, control_req)
        if control is None:
            return None
        control_text = control.text or ""
        if _traversal_signal(control_text) or _file_marker(control_text):
            return None

        for payload in cap_payloads(payloads):
            probe_req = _inject(base_request, param, payload, mode)
            if probe_req is None:
                continue
            probe = await _send(client, probe_req)
            if probe is None:
                continue
            body = probe.text or ""
            # A traversal that turns a working file operation into a server
            # error is evidence of a manipulated path. The control is a random
            # string that does not traverse, so an ordinary 200 -> 500 on
            # malformed input is not enough.
            if (
                probe.status_code >= 500
                and control.status_code < 500
                and baseline.status_code < 500
            ):
                return self._finding(
                    param,
                    mode,
                    payload,
                    body,
                    "The traversal payload caused a server-side file error that "
                    "the benign control did not produce.",
                    "firm",
                    _location(base_request, param, mode),
                )
            if _traversal_signal(body) or _file_marker(body):
                return self._finding(
                    param,
                    mode,
                    payload,
                    body,
                    "The response contains the client-controlled traversal path "
                    "or a file that the benign control did not return.",
                    "firm",
                    _location(base_request, param, mode),
                )
        return None

    def _finding(
        self,
        param: str,
        mode: str,
        payload: str,
        body: str,
        evidence: str,
        confidence: str,
        location: str,
    ) -> CheckResult:
        window = _context_window(html.unescape(body))
        return CheckResult(
            triggered=True,
            severity="high",
            title="Path traversal reflected in a file operation",
            description=(
                f"The {mode} of input '{param}' put a client-controlled "
                "traversal sequence into a file path. The benign control did "
                "not."
            ),
            evidence=(
                f"Injection point: {mode}\n"
                f"Parameter: {param}\n"
                f"Payload: {payload}\n"
                f"Signal: {evidence}\n"
                f"Context: {window.strip()[:400]}"
            ),
            remediation=(
                "Canonicalise the path against an allow-list root, reject "
                "traversal sequences after decoding, and never concatenate "
                "user input into a filesystem path."
            ),
            cwe="CWE-22",
            param=param,
            location=location,
            payload=payload,
            confidence=confidence,
            metadata={"mode": mode},
        )


def _payloads() -> list[str]:
    suffix = uuid.uuid4().hex[:10]
    return [
        # Short, writable relative paths come first: a write-only sink often
        # prints "ready to write" only when the target directory is writable,
        # and a path that climbs ten levels above the filesystem root usually
        # is not. These names are generic, not target-specific.
        rf"..\nyx-{suffix}.txt",
        f"../../nyx-{suffix}.txt",
        rf"..\..\nyx-{suffix}.txt",
        r"..\..\..\windows\win.ini",
        r"..\..\..\..\windows\win.ini",
        *TRAVERSAL_PAYLOADS,
    ]


def _traversal_signal(body: str) -> bool:
    """True when a decoded response contains traversal plus file context."""
    text = html.unescape(body)
    return ".." in text and bool(_FILE_CONTEXT.search(text))


def _file_marker(body: str) -> bool:
    text = html.unescape(body)
    return any(marker in text for marker in _FILE_MARKERS)


def _context_window(text: str) -> str:
    index = text.find("..")
    if index < 0:
        return text[:400]
    return text[max(0, index - 180) : index + 300]


def _inject(base: dict, param: str, payload: str, mode: str) -> dict | None:
    if mode == "name":
        request, location = inject_param_name(base, param, payload)
        return request if location else None
    request, _ = inject_param(base, param, payload)
    return request


def _has_name(base: dict, param: str) -> bool:
    _, location = inject_param_name(base, param, "nyxcontrol")
    return bool(location)


def _location(base: dict, param: str, mode: str) -> str:
    if mode == "name":
        _, location = inject_param_name(base, param, "nyxcontrol")
        return location or "query"
    _, location = inject_param(base, param, "nyxcontrol")
    return location or "query"


async def _send(client: httpx.AsyncClient, request: dict):
    try:
        return await client.request(**_request_args(request))
    except Exception:
        return None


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


# Kept for the existing tests and any external caller that imports it.
def _request(base: dict) -> dict:
    return _request_args(base)
