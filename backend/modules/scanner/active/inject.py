"""Replace one parameter wherever the captured request carries it.

The legacy checks build ``?param=payload`` themselves, which silently skips a
form, JSON, header or cookie input. This helper is the small common piece for
new checks that need the real location. It never invents a second parameter:
if the named input is not present, the caller can decide whether adding it to
the query is meaningful.
"""
from __future__ import annotations

import copy
import json
import re
import urllib.parse


def inject_param(base: dict, param: str, payload: str) -> tuple[dict, str]:
    """Return ``(request, location)`` with the named input replaced.

    ``location`` is one of query/form/json/header/cookie or ``query`` for the
    last-resort path. The original request is never mutated.
    """
    request = copy.deepcopy(base)
    parsed = urllib.parse.urlparse(request.get("url", ""))
    query = dict(
        urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    )
    if param in query:
        query[param] = payload
        request["url"] = parsed._replace(
            query=urllib.parse.urlencode(query)
        ).geturl()
        return request, "query"

    headers = request.get("headers") or request.get("request_headers") or {}
    headers = dict(headers)
    for key in list(headers):
        if key.lower() == param.lower():
            headers[key] = payload
            _drop_content_length(headers)
            request["headers"] = headers
            request["request_headers"] = headers
            return request, "header"

    cookie = headers.get("Cookie") or headers.get("cookie")
    if isinstance(cookie, str):
        # A raw payload can contain spaces or semicolons, which makes the
        # Cookie header invalid and the container discards the whole cookie.
        # Percent-encode the value; applications that read cookies through
        # URLDecoder (the common servlet idiom) see the original payload.
        encoded = urllib.parse.quote(payload, safe="")
        updated = re.sub(
            rf"(^|;\s*){re.escape(param)}=[^;]*",
            lambda match: f"{match.group(1)}{param}={encoded}",
            cookie,
        )
        if updated != cookie:
            headers["Cookie"] = updated
            _drop_content_length(headers)
            request["headers"] = headers
            request["request_headers"] = headers
            return request, "cookie"

    content_type = next(
        (
            value
            for key, value in headers.items()
            if key.lower() == "content-type"
        ),
        "",
    ).lower()
    body = request.get("body")
    if body is None:
        body = request.get("request_body")
    if body is None:
        body = request.get("content")

    if isinstance(body, str) and "application/x-www-form-urlencoded" in content_type:
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
        if any(key == param for key, _ in pairs):
            encoded = urllib.parse.urlencode(
                [(key, payload if key == param else value) for key, value in pairs]
            )
            _set_body(request, headers, encoded)
            return request, "form"

    if isinstance(body, str) and "application/json" in content_type:
        try:
            data = json.loads(body)
        except (TypeError, ValueError):
            data = None
        if isinstance(data, dict) and param in data:
            data[param] = payload
            _set_body(request, headers, json.dumps(data))
            return request, "json"

    query[param] = payload
    request["url"] = parsed._replace(
        query=urllib.parse.urlencode(query)
    ).geturl()
    return request, "query"


def inject_param_name(base: dict, param: str, replacement: str) -> tuple[dict, str]:
    """Rename one input instead of replacing its value.

    Some applications use the client-controlled *name* as a session key or as
    a lookup key. A value-only probe misses those cases. The replacement keeps
    the original value and only changes the key, so the request stays benign.
    """
    request = copy.deepcopy(base)
    parsed = urllib.parse.urlparse(request.get("url", ""))
    pairs = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    if any(key == param for key, _ in pairs):
        query = urllib.parse.urlencode(
            [(replacement if key == param else key, value) for key, value in pairs]
        )
        request["url"] = parsed._replace(query=query).geturl()
        return request, "query"

    headers = request.get("headers") or request.get("request_headers") or {}
    headers = dict(headers)
    for key in list(headers):
        if key.lower() == param.lower():
            headers[replacement] = headers.pop(key)
            _drop_content_length(headers)
            request["headers"] = headers
            request["request_headers"] = headers
            return request, "header"

    cookie = headers.get("Cookie") or headers.get("cookie")
    if isinstance(cookie, str):
        updated = re.sub(
            rf"(^|;\s*){re.escape(param)}=",
            lambda match: f"{match.group(1)}{replacement}=",
            cookie,
        )
        if updated != cookie:
            headers["Cookie"] = updated
            _drop_content_length(headers)
            request["headers"] = headers
            request["request_headers"] = headers
            return request, "cookie"

    content_type = next(
        (
            value
            for key, value in headers.items()
            if key.lower() == "content-type"
        ),
        "",
    ).lower()
    body = request.get("body")
    if body is None:
        body = request.get("request_body")
    if body is None:
        body = request.get("content")

    if isinstance(body, str) and "application/x-www-form-urlencoded" in content_type:
        pairs = urllib.parse.parse_qsl(body, keep_blank_values=True)
        if any(key == param for key, _ in pairs):
            encoded = urllib.parse.urlencode(
                [
                    (replacement if key == param else key, value)
                    for key, value in pairs
                ]
            )
            _set_body(request, headers, encoded)
            return request, "form"

    if isinstance(body, str) and "application/json" in content_type:
        try:
            data = json.loads(body)
        except (TypeError, ValueError):
            data = None
        if isinstance(data, dict) and param in data:
            data[replacement] = data.pop(param)
            _set_body(request, headers, json.dumps(data))
            return request, "json"

    return request, ""


def _set_body(request: dict, headers: dict, body: str) -> None:
    _drop_content_length(headers)
    request["headers"] = headers
    request["request_headers"] = headers
    request["body"] = body
    request["request_body"] = body
    request["content"] = body


def _drop_content_length(headers: dict) -> None:
    for key in list(headers):
        if key.lower() == "content-length":
            headers.pop(key, None)
