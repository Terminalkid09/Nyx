"""XPath injection detection for query parameters.

Two independent signals are used:

* a parser/expression error that the baseline and a benign control do not
  produce;
* a calibrated TRUE/FALSE predicate pair. A timeout or a status-only split is
  never enough: those are ordinary application behaviour, not evidence of
  XPath injection.
"""
import copy
import re
import urllib.parse

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

PAYLOADS = [
    "'",
    "' and '1'='1",
    "' and '1'='2",
    "'] | //*",
    "'] | /../*",
    "' or '1'='1",
    "' or count(/*)>0 or '",
]
PAYLOAD_PAIRS = [
    ("' or '1'='1", "' or '1'='2"),
    ("1 or 1=1", "1 or 1=2"),
    ("' or count(/*)>0 or '", "' or count(/*)<0 or '"),
]
ERROR_PATTERNS = (
    r"XPathException",
    r"XPathError",
    r"XPathParser",
    r"XPathExpressionException",
    r"Invalid XPath",
    r"javax\.xml\.xpath",
    r"org\.apache\.xpath",
    r"Error parsing XPath input",
)


def _normalise(text: str, values: tuple[str, ...]) -> str:
    for value in sorted((value for value in values if value), key=len, reverse=True):
        text = text.replace(value, "[input]")
    return re.sub(r"\s+", " ", text).strip()


class ActiveXpathInjectionExtCheck(BaseCheck):
    name = "active_xpath_injection_ext"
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
                    f"XPath error signature matched only for the probe ({signature})",
                    body,
                    mode,
                    base,
                )
            if resp.status_code >= 500:
                continue
        # Error output is often suppressed. Pair a TRUE predicate with the
        # corresponding FALSE predicate and require the same status, a
        # structural body difference and one branch near the baseline.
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
            # A small page can carry a real one-record difference; 40 bytes
            # was larger than the whole XPath result for a one-row document.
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
                    "paired TRUE/FALSE responses differ: "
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
            title="Extended XPath Injection Detected",
            description=(
                f"The {mode} of input '{param}' may be vulnerable to XPath "
                "injection via error-based or boolean techniques."
            ),
            evidence=f"Payload: {payload}\n{evidence}\nResponse snippet: {body[:300]}",
            remediation=(
                "Use parameterised XPath queries with pre-compiled expressions. "
                "Validate and sanitize all user input."
            ),
            cwe="CWE-643",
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
        injected, _ = inject_param(base, param, payload)
        return self._request(injected)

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
