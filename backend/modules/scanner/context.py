"""One normalized view of a request, shared by passive and active checks.

The historical checks each parse ``?query=`` themselves. That is why a form
field, a JSON property, a cookie or a header is never tested: the parameter is
invisible to them. This module is deliberately small and dependency-free so it
can be used by the passive scanner, the active matrix and tests without
starting the application.

The public contract is:

* ``RequestContext.from_event(event)`` parses one captured request.
* ``context.parameters()`` returns every mutable input with a stable
  ``location`` and ``pointer``.
* ``context.mutate(ref, payload)`` returns kwargs accepted by ``httpx``.
"""

from __future__ import annotations

import copy
import json
import re
import uuid
from dataclasses import dataclass
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlparse, urlunparse
from xml.etree import ElementTree

# Inputs we never mutate: they describe the HTTP message itself or are set by
# the transport, and changing them produces malformed requests rather than a
# security test.
_IGNORED_HEADERS = {
    "host", "content-length", "connection", "transfer-encoding", "upgrade",
    "proxy-connection", "proxy-authorization", "expect", "te", "trailer",
    "x-nyx-browser-token",
}

_MULTIPART_NAME = re.compile(r'name="([^"]+)"', re.IGNORECASE)
_MULTIPART_VALUE = re.compile(r"\r?\n\r?\n(.*?)(?:\r?\n--|\Z)", re.DOTALL)


@dataclass(frozen=True)
class ParameterRef:
    location: str
    name: str
    pointer: str
    value: str
    index: int = 0

    @property
    def key(self) -> str:
        return f"{self.location}:{self.pointer or self.name}:{self.index}"

    @property
    def display(self) -> str:
        return f"{self.location}:{self.pointer or self.name}"


@dataclass
class RequestContext:
    method: str
    url: str
    headers: dict[str, str]
    body: str | None
    _params: list[ParameterRef]

    @classmethod
    def from_event(cls, event: dict) -> "RequestContext":
        """Build a context from the event shape used by both scanners.

        ``request_headers``/``request_body`` are the captured-proxy keys;
        ``headers``/``body`` are the active-tool keys. Supporting both avoids a
        second adapter and keeps evidence consistent.
        """
        method = str(event.get("method") or "GET").upper()
        url = str(event.get("url") or "")
        if not url:
            scheme = event.get("scheme") or "http"
            host = event.get("host") or "localhost"
            path = event.get("path") or "/"
            query = event.get("query")
            url = f"{scheme}://{host}{path}"
            if query:
                url = f"{url}?{query}"

        headers = {
            str(k): str(v)
            for k, v in (event.get("request_headers") or event.get("headers") or {}).items()
        }
        body = event.get("request_body", event.get("body"))
        if isinstance(body, bytes):
            body = body.decode("utf-8", errors="replace")
        elif body is not None and not isinstance(body, str):
            body = str(body)

        context = cls(method=method, url=url, headers=headers, body=body, _params=[])
        context._params = context._parse_parameters()
        return context

    # ── parsing ──────────────────────────────────────────────────────────────

    def _parse_parameters(self) -> list[ParameterRef]:
        params: list[ParameterRef] = []
        parsed = urlparse(self.url)
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        for index, (name, value) in enumerate(query_pairs):
            params.append(ParameterRef("query", name, name, value, index))

        content_type = self._header("content-type") or ""
        body = self.body or ""
        if "application/x-www-form-urlencoded" in content_type.lower():
            for index, (name, value) in enumerate(parse_qsl(body, keep_blank_values=True)):
                params.append(ParameterRef("form", name, name, value, index))
        elif "multipart/form-data" in content_type.lower():
            params.extend(self._parse_multipart(body))
        elif "json" in content_type.lower() and body.strip():
            try:
                document = json.loads(body)
            except (TypeError, ValueError):
                document = None
            if document is not None:
                for pointer, value in _walk_json(document):
                    params.append(ParameterRef("json", pointer.rsplit("/", 1)[-1], pointer, value))
        elif "xml" in content_type.lower() and body.strip():
            try:
                root = ElementTree.fromstring(body)
            except ElementTree.ParseError:
                root = None
            if root is not None:
                for pointer, value in _walk_xml(root):
                    params.append(ParameterRef("xml", pointer.rsplit("/", 1)[-1], pointer, value))

        cookie_header = self._header("cookie")
        if cookie_header:
            jar = SimpleCookie()
            try:
                jar.load(cookie_header)
            except Exception:
                jar = SimpleCookie()
            for name, morsel in jar.items():
                params.append(ParameterRef("cookie", name, name, morsel.value))

        for name, value in self.headers.items():
            if name.lower() in _IGNORED_HEADERS:
                continue
            params.append(ParameterRef("header", name, name.lower(), value))

        path_segments = [segment for segment in parsed.path.split("/") if segment]
        for index, segment in enumerate(path_segments):
            params.append(ParameterRef("path", f"path[{index}]", f"/{index}", segment, index))
        return params

    def _parse_multipart(self, body: str) -> list[ParameterRef]:
        """Best-effort multipart field inventory (name + value, no uploads)."""
        params: list[ParameterRef] = []
        for index, match in enumerate(_MULTIPART_NAME.finditer(body)):
            name = match.group(1)
            tail = body[match.end():]
            value_match = _MULTIPART_VALUE.search(tail)
            value = value_match.group(1).strip() if value_match else ""
            params.append(ParameterRef("multipart", name, name, value, index))
        return params

    def _header(self, name: str) -> str | None:
        lowered = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lowered:
                return value
        return None

    # ── public helpers ───────────────────────────────────────────────────────

    def parameters(self, locations: set[str] | None = None) -> list[ParameterRef]:
        if locations is None:
            return list(self._params)
        return [ref for ref in self._params if ref.location in locations]

    def query_names(self) -> list[str]:
        return [ref.name for ref in self._params if ref.location == "query"]

    def filter(self, names: list[str] | None) -> list[ParameterRef]:
        """Keep only the operator-selected parameter names.

        An empty list or ``[""]`` means "everything the context found". The
        active scanner uses that for a form/JSON request whose UI has no query
        parameters to offer.
        """
        selected = {name for name in (names or []) if name}
        if not selected:
            return list(self._params)
        return [
            ref for ref in self._params
            if ref.name in selected or ref.pointer in selected or ref.key in selected
        ]

    def to_request(self) -> dict:
        return {
            "method": self.method,
            "url": self.url,
            "headers": dict(self.headers),
            "content": self.body,
        }

    def mutate(self, ref: ParameterRef, payload: str) -> dict:
        request = self.to_request()
        if ref.location == "query":
            request["url"] = self._mutate_query(ref, payload)
        elif ref.location == "form":
            pairs = parse_qsl(self.body or "", keep_blank_values=True)
            if ref.index < len(pairs):
                pairs[ref.index] = (pairs[ref.index][0], payload)
            request["content"] = urlencode(pairs)
        elif ref.location == "multipart":
            request["content"] = self._mutate_multipart(ref, payload)
        elif ref.location == "json":
            document = json.loads(self.body or "{}")
            _set_json_pointer(document, ref.pointer, payload)
            request["content"] = json.dumps(document)
        elif ref.location == "xml":
            request["content"] = self._mutate_xml(ref, payload)
        elif ref.location == "cookie":
            request["headers"] = self._mutate_cookie(ref, payload)
        elif ref.location == "header":
            request["headers"] = dict(self.headers)
            for key in list(request["headers"]):
                if key.lower() == ref.name.lower():
                    request["headers"][key] = payload
                    break
        elif ref.location == "path":
            request["url"] = self._mutate_path(ref, payload)
        else:
            raise ValueError(f"Unsupported parameter location: {ref.location}")
        return request

    def _mutate_query(self, ref: ParameterRef, payload: str) -> str:
        parsed = urlparse(self.url)
        pairs = parse_qsl(parsed.query, keep_blank_values=True)
        if ref.index < len(pairs):
            pairs[ref.index] = (pairs[ref.index][0], payload)
        else:
            pairs.append((ref.name, payload))
        return urlunparse(parsed._replace(query=urlencode(pairs)))

    def _mutate_cookie(self, ref: ParameterRef, payload: str) -> dict[str, str]:
        jar = SimpleCookie()
        jar.load(self._header("cookie") or "")
        jar[ref.name] = payload
        headers = dict(self.headers)
        for key in list(headers):
            if key.lower() == "cookie":
                headers[key] = "; ".join(f"{name}={morsel.value}" for name, morsel in jar.items())
                return headers
        headers["Cookie"] = "; ".join(f"{name}={morsel.value}" for name, morsel in jar.items())
        return headers

    def _mutate_path(self, ref: ParameterRef, payload: str) -> str:
        parsed = urlparse(self.url)
        segments = parsed.path.split("/")
        # ``path[0]`` points at the first non-empty segment; leading slash is
        # preserved so the request still targets the same route shape.
        non_empty = [index for index, segment in enumerate(segments) if segment]
        if ref.index < len(non_empty):
            segments[non_empty[ref.index]] = quote(payload, safe="/")
        return urlunparse(parsed._replace(path="/".join(segments)))

    def _mutate_multipart(self, ref: ParameterRef, payload: str) -> str:
        body = self.body or ""
        matches = list(_MULTIPART_NAME.finditer(body))
        if ref.index >= len(matches):
            return body
        start = matches[ref.index].end()
        value_match = _MULTIPART_VALUE.search(body[start:])
        if not value_match:
            return body
        value_start = start + value_match.start(1)
        value_end = start + value_match.end(1)
        return body[:value_start] + payload + body[value_end:]

    def _mutate_xml(self, ref: ParameterRef, payload: str) -> str:
        root = ElementTree.fromstring(self.body or "<root/>")
        target = _find_xml_element(root, ref.pointer)
        if target is not None:
            target.text = payload
        return ElementTree.tostring(root, encoding="unicode")


def _walk_json(value: Any, pointer: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_pointer = f"{pointer}/{_escape_pointer(str(key))}"
            if isinstance(child, (dict, list)):
                found.extend(_walk_json(child, child_pointer))
            else:
                found.append((child_pointer, "" if child is None else str(child)))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_pointer = f"{pointer}/{index}"
            if isinstance(child, (dict, list)):
                found.extend(_walk_json(child, child_pointer))
            else:
                found.append((child_pointer, "" if child is None else str(child)))
    return found


def _escape_pointer(value: str) -> str:
    return value.replace("~", "~0").replace("/", "~1")


def _unescape_pointer(value: str) -> str:
    return value.replace("~1", "/").replace("~0", "~")


def _set_json_pointer(document: Any, pointer: str, value: str) -> None:
    parts = [_unescape_pointer(part) for part in pointer.split("/") if part]
    current = document
    for part in parts[:-1]:
        if isinstance(current, list):
            current = current[int(part)]
        else:
            current = current[part]
    if not parts:
        return
    last = parts[-1]
    if isinstance(current, list):
        current[int(last)] = value
    else:
        current[last] = value


def _walk_xml(element: ElementTree.Element, pointer: str = "") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    tag = element.tag.rsplit("}", 1)[-1]
    element_pointer = f"{pointer}/{tag}"
    if element.text and element.text.strip():
        found.append((element_pointer, element.text.strip()))
    for name, value in element.attrib.items():
        found.append((f"{element_pointer}/@{name}", value))
    for child in element:
        found.extend(_walk_xml(child, element_pointer))
    return found


def _find_xml_element(root: ElementTree.Element, pointer: str) -> ElementTree.Element | None:
    current = root
    for part in [part for part in pointer.split("/") if part]:
        if part.startswith("@"):
            return None
        match = None
        for child in current:
            if child.tag.rsplit("}", 1)[-1] == part:
                match = child
                break
        if match is None:
            return None
        current = match
    return current


def synthetic_request_id() -> str:
    return str(uuid.uuid4())


def merge_metadata(result, **extra) -> None:
    """Attach check-specific metadata without losing what the check set."""
    current = dict(getattr(result, "metadata", None) or {})
    current.update({key: value for key, value in extra.items() if value is not None})
    result.metadata = current
