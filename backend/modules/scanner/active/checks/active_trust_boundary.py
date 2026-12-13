"""Trust-boundary detection for session storage.

A session store is server-side state, but it stops being trusted when the
application writes a raw client value into it and later treats that value as
authoritative. The observable signal is a unique canary reflected in a
session/stored/saved confirmation, with no such reflection in the baseline.

This is deliberately a firm finding, not a confirmed one: an application may
echo a value after storing it safely. The evidence gives the operator the
exact request and the surrounding text to review.
"""
from __future__ import annotations

import re
import uuid

import httpx

from modules.scanner.active.inject import inject_param, inject_param_name
from modules.scanner.base_check import BaseCheck, CheckResult

_SESSION_CONTEXT = re.compile(
    r"session|stored|saved|persist|remember|attribute", re.IGNORECASE
)


class TrustBoundaryCheck(BaseCheck):
    name = "active_trust_boundary"
    supported_locations = frozenset(
        {"query", "form", "json", "xml", "multipart", "graphql", "cookie", "header", "path"}
    )

    async def run(self, base_request: dict, target_params: list[str]) -> list[CheckResult]:
        results: list[CheckResult] = []
        canary = f"nyxtrust{uuid.uuid4().hex[:10]}"
        # One extra character survives a server-side substring/trim of the
        # last byte; the canary itself is still an unambiguous prefix.
        name_canary = f"{canary}X"
        # Some handlers replace or trim the last character. A 16-character
        # random prefix is still unique enough to match the stored value.
        match_canary = canary[:-2]
        try:
            async with httpx.AsyncClient(
                verify=False, timeout=10, follow_redirects=False
            ) as client:
                for param in target_params:
                    probes = []
                    value_probe, value_location = inject_param(
                        base_request, param, canary
                    )
                    probes.append((value_probe, value_location, "value"))
                    name_probe, name_location = inject_param_name(
                        base_request, param, name_canary
                    )
                    if name_location:
                        probes.append((name_probe, name_location, "name"))
                    for probe, location, vector in probes:
                        try:
                            response = await client.request(**_request(probe))
                        except Exception:
                            continue
                        body = response.text or ""
                        index = body.find(match_canary)
                        if index < 0:
                            continue
                        window = body[max(0, index - 220) : index + 320]
                        if not _SESSION_CONTEXT.search(window):
                            continue
                        where = (
                            f"The {location} input '{param}'"
                            if vector == "value"
                            else f"The {location} input named by '{param}'"
                        )
                        results.append(
                            CheckResult(
                                triggered=True,
                                severity="high",
                                title=(
                                    "User input written into a session"
                                    if vector == "value"
                                    else "User-controlled key written into a session"
                                ),
                                description=(
                                    f"{where} is echoed inside a "
                                    "session/storage confirmation. If the "
                                    "application later trusts that session "
                                    "value, the client has crossed the trust "
                                    "boundary."
                                ),
                                evidence=(
                                    f"Location: {location}\n"
                                    f"Parameter: {param}\n"
                                    f"Vector: {vector}\n"
                                    f"Payload: {name_canary if vector == 'name' else canary}\n"
                                    f"Context: {window.strip()[:400]}\n"
                                    f"Status: {response.status_code}"
                                ),
                                remediation=(
                                    "Store server-derived values in the "
                                    "session, or validate and canonicalise "
                                    "client input against an allow-list before "
                                    "persisting it."
                                ),
                                cwe="CWE-501",
                                param=param,
                                location=location,
                                payload=(
                                    name_canary if vector == "name" else canary
                                ),
                                confidence="firm",
                                metadata={"canary": canary, "vector": vector},
                            )
                        )
                        break
                    if results and results[-1].param == param:
                        break
        except Exception:
            return results
        return results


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
