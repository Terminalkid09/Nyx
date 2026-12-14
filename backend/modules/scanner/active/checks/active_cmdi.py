"""Command-injection probes for query, form, cookie and header inputs.

The existing scanner had no command-injection check, so the OWASP Benchmark
cmdi cases were always false negatives. A simple reflected marker would flag a
safe echo of the payload, so every probe expects output that is *not* present
in the payload itself: shell arithmetic on Unix, ``where cmd``/``ver`` on
Windows.

Both the input value and the input name are tested. A handler that uses a
parameter name inside a shell command (for example an enumeration that passes
the key to ``exec``) is only reachable through the name. A benign control and
the untouched baseline are checked first, so a page that already prints the
marker is not reported.

Some sinks pass the input through an environment array and return no command
output (``Runtime.exec(args, argsEnv)``). Those are not observable over HTTP
and remain an honest DAST limit; the check does not pretend otherwise.
"""
from __future__ import annotations

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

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
        {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        async with httpx.AsyncClient(verify=False, timeout=3) as client:
            baseline = await _send(client, base_request)
            baseline_text = baseline.text if baseline is not None else ""

            for param in target_params:
                for mode in ("value", "name"):
                    if mode == "name" and not _has_name(base_request, param):
                        continue
                    finding = await self._probe_mode(
                        client, base_request, param, mode, baseline_text
                    )
                    if finding:
                        results.append(finding)
                        break
        return results

    async def _probe_mode(
        self,
        client: httpx.AsyncClient,
        base_request: dict,
        param: str,
        mode: str,
        baseline_text: str,
    ) -> CheckResult | None:
        control_req = _inject(base_request, param, "nyxcontrol", mode)
        if control_req is None:
            return None
        control = await _send(client, control_req)
        if control is None:
            return None

        for payload, marker in cap_payloads(CMDI_PAYLOADS):
            if marker in baseline_text or marker in (control.text or ""):
                continue
            modified = _inject(base_request, param, payload, mode)
            if modified is None:
                continue
            response = await _send(client, modified)
            if response is None:
                continue
            if marker in (response.text or "") and marker not in payload:
                return CheckResult(
                    triggered=True,
                    severity="critical",
                    title="Command injection detected",
                    description=(
                        f"The {mode} of input '{param}' reaches a shell and "
                        "executes injected commands."
                    ),
                    evidence=(
                        f"Injection point: {mode} "
                        f"({_location(base_request, param, mode)})\n"
                        f"Payload: {payload}\n"
                        f"Status: {response.status_code}\n"
                        f"Command output: {marker}"
                    ),
                    remediation=(
                        "Never build shell commands from input. Use an argument "
                        "array and an allowlist."
                    ),
                    cwe="CWE-78",
                    param=param,
                    location=_location(base_request, param, mode),
                    payload=payload,
                    confidence="confirmed",
                )
        return None


def _inject(base: dict, param: str, payload: str, mode: str = "value") -> dict | None:
    """Return the request with the named input replaced (value or name)."""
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
