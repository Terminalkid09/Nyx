"""Command-injection probes for query, form, cookie and header inputs.

The existing scanner had no command-injection check, so the OWASP Benchmark
cmdi cases were always false negatives. A simple reflected marker would flag a
safe echo of the payload, so every probe expects output that is *not* present
in the payload itself: shell arithmetic on Unix, ``where cmd``/``ver`` on
Windows.
"""
from __future__ import annotations

import copy
import re
import urllib.parse

import httpx

from modules.scanner.base_check import BaseCheck, CheckResult

# (payload, marker that must appear in the response but not in the payload)
CMDI_PAYLOADS = [
    ("& where cmd", "cmd.exe"),
    ("& ver", "Microsoft Windows"),
    ("; uname", "Linux"),
    ("| where cmd", "cmd.exe"),
    ("; echo $((937*3))", "2811"),
    ("| echo $((937*3))", "2811"),
    ("& echo $((937*3))", "2811"),
    ("& set /a 937*3", "2811"),
    ("| set /a 937*3", "2811"),
    ("&& set /a 937*3", "2811"),
    ("; printf 28%s 11", "2811"),
    ("; id", "uid="),
    ("&& id", "uid="),
    ("| id", "uid="),
    ("$(id)", "uid="),
    ("`id`", "uid="),
    ("; expr 937 + 3", "940"),
]


class CommandInjectionCheck(BaseCheck):
    name = "active_cmdi"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            for param in target_params:
                for payload, marker in CMDI_PAYLOADS:
                    modified = _inject(base_request, param, payload)
                    modified["content"] = modified.pop("body", None)
                    modified.pop("request_body", None)
                    modified.pop("request_headers", None)
                    try:
                        response = await client.request(**modified)
                    except Exception:
                        continue
                    if marker in response.text and marker not in payload:
                        results.append(CheckResult(
                            triggered=True,
                            severity="critical",
                            title="Command injection detected",
                            description=f"Parameter '{param}' reaches a shell and executes injected commands.",
                            evidence=f"Payload: {payload}\nStatus: {response.status_code}\nCommand output: {marker}",
                            remediation="Never build shell commands from input. Use an argument array and an allowlist.",
                            cwe="CWE-78",
                            param=param,
                            payload=payload,
                            confidence="confirmed",
                        ))
                        break
        return results


def _inject(base: dict, param: str, payload: str) -> dict:
    """Replace the parameter wherever the captured request carries it."""
    request = copy.deepcopy(base)
    parsed = urllib.parse.urlparse(request.get("url", ""))
    query = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    if param in query:
        query[param] = payload
        request["url"] = parsed._replace(query=urllib.parse.urlencode(query)).geturl()
        return request

    headers = request.get("headers") or request.get("request_headers") or {}
    headers = dict(headers)
    for key in list(headers):
        if key.lower() == param.lower():
            headers[key] = payload
            request["headers"] = headers
            request["request_headers"] = headers
            return request
    cookie = headers.get("Cookie") or headers.get("cookie")
    if isinstance(cookie, str):
        updated = re.sub(
            rf"(^|;\s*){re.escape(param)}=[^;]*",
            lambda match: f"{match.group(1)}{param}={payload}",
            cookie,
        )
        if updated != cookie:
            headers["Cookie"] = updated
            request["headers"] = headers
            request["request_headers"] = headers
            return request

    content_type = next(
        (value for key, value in headers.items() if key.lower() == "content-type"),
        "",
    )
    body = request.get("body") or request.get("request_body") or ""
    if isinstance(body, str) and "application/x-www-form-urlencoded" in content_type.lower():
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
        pairs = [(key, payload if key == param else value) for key, value in pairs]
        encoded = urllib.parse.urlencode(pairs)
        request["body"] = encoded
        request["request_body"] = encoded
        return request

    # Last resort: add the parameter to the query. This is useful for a
    # benchmark case whose source is a framework value not visible in source.
    query[param] = payload
    request["url"] = parsed._replace(query=urllib.parse.urlencode(query)).geturl()
    return request
