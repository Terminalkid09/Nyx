"""LDAP injection detection for query parameters.

Error strings and wildcard TRUE/FALSE behaviour are both checked against a
baseline. A timeout is no longer reported as injection: slow directory
servers and network timeouts are not evidence that a filter was manipulated.
"""
import copy
import re
import urllib.parse

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

PAYLOADS = [
    "*)(uid=*))(|(uid=*",
    "*",
    "*)(|(uid=*",
    "admin*",
    "*)(objectClass=*",
]
PAYLOAD_PAIRS = [
    ("*", "nyxnosuchidentity"),
    ("admin*", "nyxnosuchidentity"),
    ("*)(uid=*))(|(uid=*", "nyxnosuchidentity"),
]
ERROR_PATTERNS = (
    r"LDAPException",
    r"javax\.naming",
    r"Invalid DN",
    r"LDAP error",
    r"Protocol error",
    r"bad search filter",
    r"LDAP query failed",
)


def _normalise(text: str, values: tuple[str, ...]) -> str:
    for value in sorted((value for value in values if value), key=len, reverse=True):
        text = text.replace(value, "[input]")
    return re.sub(r"\s+", " ", text).strip()


class ActiveLdapFormFieldsCheck(BaseCheck):
    name = "active_ldap_form_fields"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        async with httpx.AsyncClient(verify=False, timeout=15) as client:
            try:
                baseline = await client.request(**self._request(base_request))
            except Exception:
                return results
            if baseline.status_code >= 500:
                return results

            for param in target_params:
                for mode in ("value", "name"):
                    if mode == "name" and not _has_name(base_request, param):
                        continue
                    result = await self._probe_param(
                        client, base_request, param, baseline, mode
                    )
                    if result:
                        results.append(result)
                        break
        return results

    async def _probe_param(
        self,
        client: httpx.AsyncClient,
        base: dict,
        param: str,
        baseline: httpx.Response,
        mode: str = "value",
    ) -> CheckResult | None:
        baseline_text = baseline.text or ""
        baseline_norm = _normalise(baseline_text, ())

        for payload in cap_payloads(PAYLOADS):
            try:
                resp = await client.request(
                    **self._inject(base, param, payload, mode)
                )
            except Exception:
                continue
            body = resp.text or ""
            signature = next(
                (
                    pattern
                    for pattern in ERROR_PATTERNS
                    if re.search(pattern, body, re.I)
                    and not re.search(pattern, baseline_text, re.I)
                ),
                None,
            )
            if signature:
                return self._finding(
                    param,
                    payload,
                    f"LDAP error signature matched only for the probe ({signature})",
                    body,
                    mode,
                    base,
                )
            if resp.status_code >= 500:
                continue
        for true_payload, false_payload in cap_payloads(PAYLOAD_PAIRS):
            try:
                true_resp = await client.request(
                    **self._inject(base, param, true_payload, mode)
                )
                false_resp = await client.request(
                    **self._inject(base, param, false_payload, mode)
                )
            except Exception:
                continue
            if true_resp.status_code != false_resp.status_code:
                continue
            if true_resp.status_code >= 500:
                continue
            true_norm = _normalise(
                true_resp.text or "", (param, true_payload, false_payload)
            )
            false_norm = _normalise(
                false_resp.text or "", (param, true_payload, false_payload)
            )
            if true_norm == false_norm:
                continue
            threshold = max(20, int(min(len(true_norm), len(false_norm)) * 0.08))
            if abs(len(true_norm) - len(false_norm)) <= threshold:
                continue
            near = max(80, int(len(baseline_norm) * 0.05))
            if min(
                abs(len(true_norm) - len(baseline_norm)),
                abs(len(false_norm) - len(baseline_norm)),
            ) > near:
                continue
            return self._finding(
                param,
                true_payload,
                (
                    "paired wildcard TRUE/FALSE responses differ: "
                    f"TRUE={len(true_norm)}B, FALSE={len(false_norm)}B, "
                    f"baseline={len(baseline_norm)}B"
                ),
                true_resp.text or "",
                mode,
                base,
            )
        return None

    def _finding(
        self,
        param: str,
        payload: str,
        evidence: str,
        body: str,
        mode: str = "value",
        base: dict | None = None,
    ) -> CheckResult:
        return CheckResult(
            triggered=True,
            severity="high",
            title="LDAP Injection in Form Fields",
            description=(
                f"The {mode} of input '{param}' changed the directory result "
                "or produced a directory error absent from the baseline."
            ),
            evidence=f"Payload: {payload}\n{evidence}\nResponse snippet: {body[:300]}",
            remediation=(
                "Use LDAP escaping functions for all user input. Validate and "
                "sanitize values before building a filter."
            ),
            cwe="CWE-90",
            param=param,
            location=_location(base, param, mode) if base else "query",
            confidence="firm",
            payload=payload,
        )

    def _request(self, base: dict) -> dict:
        request = copy.deepcopy(base)
        return {
            "method": str(request.get("method") or "GET").upper(),
            "url": request.get("url", ""),
            "headers": request.get("headers") or {},
            **({"content": request["body"]} if request.get("body") is not None else {}),
        }

    def _inject_payload(self, base: dict, param: str, payload: str) -> dict:
        """Backward-compatible query-only helper used by older tests."""
        req = self._request(base)
        parsed = urllib.parse.urlparse(req["url"])
        params = dict(urllib.parse.parse_qsl(parsed.query))
        params[param] = payload
        req["url"] = parsed._replace(query=urllib.parse.urlencode(params)).geturl()
        return req

    def _inject(self, base: dict, param: str, payload: str, mode: str) -> dict:
        if mode == "name":
            injected, location = inject_param_name(base, param, payload)
            return self._request(injected if location else base)
        injected, _ = inject_param(base, param, payload)
        return self._request(injected)


def _has_name(base: dict, param: str) -> bool:
    _, location = inject_param_name(base, param, "nyxcontrol")
    return bool(location)


def _location(base: dict, param: str, mode: str) -> str:
    if mode == "name":
        _, location = inject_param_name(base, param, "nyxcontrol")
        return location or "query"
    _, location = inject_param(base, param, "nyxcontrol")
    return location or "query"
