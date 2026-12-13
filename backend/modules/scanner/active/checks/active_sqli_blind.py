"""Boolean-blind SQL injection detection via calibrated differential analysis.

A blind pair is only reported when all of these hold:

* the TRUE and FALSE probes have the same status code (and neither is a 5xx);
* their normalised bodies differ by more than page-level noise;
* at least one branch still resembles the untouched baseline, so ordinary
  search-result variation is not mistaken for a SQL predicate;
* the injected values are removed from both bodies before comparing, so a
  reflected payload cannot create the difference by itself.

That is deliberately stricter than the old "any size/hash difference" check,
which flagged ordinary dynamic pages (timestamps, CSRF tokens, ads).
"""
import copy
import re

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult, cap_payloads

# Paired payloads: (TRUE, FALSE, operator)
BLIND_PAIRS: list[tuple[str, str, str]] = [
    ("1' AND '1'='1", "1' AND '1'='2", "string"),
    ("1 AND 1=1", "1 AND 1=2", "numeric"),
    ("1' OR '1'='1", "1' OR '1'='2", "string-or"),
    ("1 OR 1=1", "1 OR 1=2", "numeric-or"),
    ("1' AND 1=1--", "1' AND 1=2--", "string-comment"),
    ("1 AND 1=1--", "1 AND 1=2--", "numeric-comment"),
    ("1' AND SLEEP(0)='1", "1' AND SLEEP(0)='2", "string-equality"),
]

# Supporting evidence only: extra rows make a paired difference more
# convincing, but must never be the only reason for a finding.
_EXTRA_DATA_PATTERNS = [
    re.compile(r"<tr[^>]*>", re.IGNORECASE),
    re.compile(r"<li[^>]*>", re.IGNORECASE),
    re.compile(r"<div[^>]*class[^>]*item[^>]*>", re.IGNORECASE),
    re.compile(r"<article[^>]*>", re.IGNORECASE),
]


def _normalise(text: str, values: tuple[str, ...]) -> str:
    for value in sorted((value for value in values if value), key=len, reverse=True):
        text = text.replace(value, "[input]")
    return re.sub(r"\s+", " ", text).strip()


class ActiveSqliBlindCheck(BaseCheck):
    """Boolean-blind SQL injection — calibrated differential analysis."""

    name = "active_sqli_blind"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        async with httpx.AsyncClient(verify=False, timeout=10) as client:
            try:
                baseline = await client.request(**self._build(base_request))
            except Exception:
                return results
            if baseline is None or baseline.status_code >= 500:
                return results
            baseline_text = baseline.text or ""
            baseline_norm = _normalise(baseline_text, ())
            if not baseline_norm:
                return results

            for param in target_params:
                for mode in ("value", "name"):
                    if mode == "name" and not _has_name(base_request, param):
                        continue
                    for true_payload, false_payload, operator in cap_payloads(BLIND_PAIRS):
                        try:
                            result = await self._test_pair(
                                client,
                                base_request,
                                param,
                                true_payload,
                                false_payload,
                                operator,
                                baseline,
                                baseline_norm,
                                mode,
                            )
                            if result:
                                results.append(result)
                                break  # One confirmed pair per parameter is enough
                        except Exception:
                            continue
        return results

    async def _test_pair(
        self,
        client: httpx.AsyncClient,
        base: dict,
        param: str,
        true_payload: str,
        false_payload: str,
        operator: str,
        baseline: httpx.Response,
        baseline_norm: str,
        mode: str = "value",
    ) -> CheckResult | None:
        true_resp = await client.request(
            **self._inject(base, param, true_payload, mode)
        )
        false_resp = await client.request(
            **self._inject(base, param, false_payload, mode)
        )

        # A status split is not a SQL predicate: a 500 on the FALSE branch is
        # an error-handling difference, and comparing a 200 with a 404 would
        # flag every importable parameter. Error-based checks own that space.
        if true_resp.status_code != false_resp.status_code:
            return None
        if true_resp.status_code >= 500:
            return None

        true_norm = _normalise(
            true_resp.text or "", (param, true_payload, false_payload)
        )
        false_norm = _normalise(
            false_resp.text or "", (param, true_payload, false_payload)
        )
        if true_norm == false_norm:
            return None

        # A one-row page can differ by only ~30 bytes after whitespace
        # normalisation; a 40-byte floor missed real boolean predicates.
        threshold = max(20, int(min(len(true_norm), len(false_norm)) * 0.08))
        if abs(len(true_norm) - len(false_norm)) <= threshold:
            return None

        # One branch must still look like the untouched page. Without this,
        # two equally different pages (A/B tests, pagination, randomized ads)
        # would be reported as injection.
        near = max(80, int(len(baseline_norm) * 0.05))
        if min(
            abs(len(true_norm) - len(baseline_norm)),
            abs(len(false_norm) - len(baseline_norm)),
        ) > near:
            return None

        evidence = [
            f"TRUE/FALSE bodies differ: TRUE={len(true_norm)}B, "
            f"FALSE={len(false_norm)}B, baseline={len(baseline_norm)}B"
        ]
        true_rows = sum(1 for pattern in _EXTRA_DATA_PATTERNS if pattern.search(true_resp.text or ""))
        false_rows = sum(1 for pattern in _EXTRA_DATA_PATTERNS if pattern.search(false_resp.text or ""))
        if true_rows > false_rows:
            evidence.append(
                f"TRUE response contains {true_rows - false_rows} more data-row patterns"
            )

        return CheckResult(
            triggered=True,
            severity="high",
            title=f"Boolean-blind SQL Injection ({operator})",
            description=(
                f"The {mode} of input '{param}' responds differently to TRUE "
                f"vs FALSE SQL conditions, while both branches stay close to "
                "the baseline."
            ),
            evidence="\n".join(evidence),
            remediation=(
                "Use parameterized queries / prepared statements. "
                "Never concatenate user input into SQL."
            ),
            cwe="CWE-89",
            param=param,
            location=_location(base, param, mode),
            confidence="firm",
            payload=true_payload,
        )

    def _build(self, base: dict) -> dict:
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
        return self._build(injected)

    def _inject(self, base: dict, param: str, payload: str, mode: str) -> dict:
        if mode == "name":
            injected, location = inject_param_name(base, param, payload)
            return self._build(injected if location else base)
        injected, _ = inject_param(base, param, payload)
        return self._build(injected)


def _has_name(base: dict, param: str) -> bool:
    _, location = inject_param_name(base, param, "nyxcontrol")
    return bool(location)


def _location(base: dict, param: str, mode: str) -> str:
    if mode == "name":
        _, location = inject_param_name(base, param, "nyxcontrol")
        return location or "query"
    _, location = inject_param(base, param, "nyxcontrol")
    return location or "query"
