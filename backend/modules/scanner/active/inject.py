"""Replace one parameter wherever the captured request carries it.

The legacy checks build ``?param=payload`` themselves, which silently skips a
form, JSON, XML, multipart, GraphQL, header, cookie or path input. This helper
is the common location-aware piece for every check that needs the real input
location. It never invents a second parameter when the named input is present:
the parser decides where it lives. A parameter that is genuinely absent still
falls back to the query string, preserving the old scanner behaviour.
"""
from __future__ import annotations

import copy
import urllib.parse

from modules.scanner.context import ParameterRef, RequestContext


def inject_param(base: dict, param: str, payload: str) -> tuple[dict, str]:
    """Return ``(request, location)`` with the named input replaced.

    ``location`` is one of query/form/json/xml/multipart/graphql/header/cookie/
    path, or ``query`` for the last-resort path. The original request is never
    mutated.
    """
    context = RequestContext.from_event(base)
    ref = _find_ref(context, param)
    if ref is not None:
        return _to_legacy(base, context.mutate(ref, payload)), ref.location

    # Backward-compatible fallback: a caller explicitly asked to scan a name
    # that is not present in the captured request. Adding it to the query is
    # the historical behaviour and is still useful for manually supplied
    # parameter names.
    request = copy.deepcopy(base)
    parsed = urllib.parse.urlparse(request.get("url", ""))
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    query.append((param, payload))
    request["url"] = parsed._replace(query=urllib.parse.urlencode(query)).geturl()
    return request, "query"


def inject_param_name(base: dict, param: str, replacement: str) -> tuple[dict, str]:
    """Rename one input instead of replacing its value.

    Some applications use the client-controlled *name* as a session key, a
    lookup key or a shell token. A value-only probe misses those cases. The
    replacement keeps the original value and only changes the key, so the
    request stays benign. If the input is absent the request is returned
    unchanged and the location is empty, matching the old contract.
    """
    context = RequestContext.from_event(base)
    ref = _find_ref(context, param)
    if ref is None:
        return copy.deepcopy(base), ""
    return _to_legacy(base, context.rename(ref, replacement)), ref.location


def _find_ref(context: RequestContext, param: str) -> ParameterRef | None:
    refs = context.parameters()
    # Exact pointer/key first: JSON and XML callers may name a nested input by
    # its pointer rather than by its leaf name.
    for ref in refs:
        if param in (ref.pointer, ref.key):
            return ref
    for ref in refs:
        if ref.name == param:
            return ref
    # HTTP field names are case-insensitive. JSON/XML names are not, so this
    # second pass is limited to headers and cookies.
    lowered = param.lower()
    for ref in refs:
        if ref.location in {"header", "cookie"} and ref.name.lower() == lowered:
            return ref
    return None


def _to_legacy(base: dict, request: dict) -> dict:
    """Return the captured-request shape the existing checks already consume."""
    headers = dict(request.get("headers") or {})
    result = {
        **copy.deepcopy(base),
        "method": str(request.get("method") or base.get("method") or "GET").upper(),
        "url": str(request.get("url") or base.get("url") or ""),
        "headers": headers,
        "request_headers": headers,
    }
    content = request.get("content")
    if content is not None:
        text = content.decode("utf-8", errors="replace") if isinstance(content, bytes) else str(content)
        result["body"] = text
        result["request_body"] = text
        result["content"] = text
    return result
