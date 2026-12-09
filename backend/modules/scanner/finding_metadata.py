"""Derive first-class finding context from a check result and its response.

Most of the 200+ passive checks already write useful evidence text, but they do
not set a structured parameter or location. Instead of editing every check, the
scanner enriches each result here: a parameter named in the evidence becomes
``result.param``; the wording selects the location; and the evidence vocabulary
selects a confidence level. Checks that already set a field keep it.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlparse

from modules.scanner.context import RequestContext

_PARAM_PATTERNS = (
    re.compile(r"parameter\s+['\"`]([^'\"`]+)['\"`]", re.IGNORECASE),
    re.compile(r"param(?:eter)?\s*[:=]\s*['\"`]?([A-Za-z0-9_.\[\]-]+)", re.IGNORECASE),
    re.compile(r"(?:header|cookie|field|property|node|segment)\s+['\"`]([^'\"`]+)['\"`]", re.IGNORECASE),
    re.compile(r"['\"`]([A-Za-z0-9_.\[\]-]{1,80})['\"`]\s+(?:parameter|header|cookie|field)", re.IGNORECASE),
)

_HEADER_WORDS = ("header", "x-forwarded", "user-agent", "referer", "origin", "host header")
_COOKIE_WORDS = ("cookie",)
_JSON_WORDS = ("json", "property", "pointer")
_FORM_WORDS = ("form", "field", "multipart")
_PATH_WORDS = ("path", "segment", "route")


def derive_finding_metadata(result, event: dict, default_location: str | None = None) -> None:
    """Fill location/param/confidence/metadata in place, conservatively."""
    evidence = str(getattr(result, "evidence", None) or "")
    description = str(getattr(result, "description", None) or "")
    haystack = f"{evidence}\n{description}".lower()

    if not getattr(result, "param", None):
        for pattern in _PARAM_PATTERNS:
            match = pattern.search(evidence)
            if match:
                result.param = match.group(1).strip()
                break

    if not getattr(result, "location", None) or result.location == "unknown":
        result.location = _infer_location(haystack, result.param, event, default_location)

    if not getattr(result, "confidence", None):
        result.confidence = _infer_confidence(haystack)

    metadata = dict(getattr(result, "metadata", None) or {})
    metadata.setdefault("url", event.get("url"))
    metadata.setdefault("status", event.get("response_status") or event.get("status"))
    result.metadata = {key: value for key, value in metadata.items() if value is not None}


def _infer_location(
    haystack: str,
    param: str | None,
    event: dict,
    default_location: str | None,
) -> str:
    if any(word in haystack for word in _COOKIE_WORDS):
        return "cookie"
    if any(word in haystack for word in _HEADER_WORDS):
        return "header"
    if any(word in haystack for word in _JSON_WORDS):
        return "json"
    if any(word in haystack for word in _FORM_WORDS):
        return "form"
    if any(word in haystack for word in _PATH_WORDS):
        return "path"
    if default_location:
        return default_location
    try:
        context = RequestContext.from_event(event)
        if param and any(ref.name == param for ref in context.parameters({"query"})):
            return "query"
        if param and any(ref.location == "header" and ref.name.lower() == param.lower() for ref in context.parameters()):
            return "header"
        if param and any(ref.location == "cookie" and ref.name == param for ref in context.parameters()):
            return "cookie"
        if context.query_names():
            return "query"
    except Exception:
        pass
    return "path"


def _infer_confidence(haystack: str) -> str:
    if any(word in haystack for word in ("confirmed", "baseline", "control", "reproduced", "second payload")):
        return "confirmed"
    if any(word in haystack for word in ("reflected", "signature", "pattern", "matched", "detected", "payload")):
        return "firm"
    return "tentative"


def is_query_parameter(url: str, name: str | None) -> bool:
    if not name:
        return False
    pairs = parse_qsl(urlparse(url or "").query, keep_blank_values=True)
    return any(key == name for key, _ in pairs)
