"""§11.4 — multi-role A/B replay for object-level authorization bugs.

Identity A's captured request is replayed twice against the same URL: once
with A's identity headers and once with B's. If B receives the same successful
resource representation as A, the endpoint is a candidate IDOR / broken
tenant-isolation finding.

Only the two captured requests are replayed; no URL or header is supplied by
the caller. The target URL still goes through the normal scope checker, and
responses are bounded before comparison so a hostile target cannot exhaust
memory.
"""
import asyncio
import difflib
import json
import logging
from urllib.parse import urlparse

import httpx

from core.scope import ScopeViolation

logger = logging.getLogger(__name__)

# Headers that carry the caller's identity. Everything else (content type,
# user agent, host) comes from request A so the two probes differ only in
# authentication.
_IDENTITY_HEADERS = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-session-token",
    "x-csrf-token",
    "x-xsrf-token",
})

MAX_COMPARE_BYTES = 1_000_000
MAX_DIFF_CHARS = 8_000
_LOGIN_MARKERS = ("login", "signin", "sign-in", "auth")


def _identity_signature(headers) -> tuple[tuple[str, str], ...]:
    """Return the normalised identity headers of a captured request.

    Two requests with the same signature authenticate as the same principal,
    so any difference between their replies is not an authorization
    difference. Header names are case-insensitive.
    """
    pairs = [
        (str(key).lower(), str(value).strip())
        for key, value in (headers or {}).items()
        if str(key).lower() in _IDENTITY_HEADERS
    ]
    return tuple(sorted(pairs))


def _identity_headers(base: dict, identity: dict) -> dict:
    """Keep A's transport headers but swap every identity header for B's.

    A's auth headers are removed first: if B is anonymous, the probe must be
    anonymous too instead of silently reusing A's session.
    """
    headers = {
        str(key): str(value)
        for key, value in (base or {}).items()
        if str(key).lower() not in _IDENTITY_HEADERS
    }
    for key, value in (identity or {}).items():
        if str(key).lower() in _IDENTITY_HEADERS:
            headers[str(key)] = str(value)
    return headers


def _canonical(text: str, content_type: str | None) -> str:
    """Normalise bodies so JSON key order / HTML whitespace do not hide a match."""
    text = text[:200_000]
    if content_type and "json" in content_type.lower():
        try:
            return json.dumps(
                json.loads(text), sort_keys=True, separators=(",", ":"), ensure_ascii=False
            )
        except (ValueError, TypeError):
            pass
    return " ".join(text.split())


def _login_redirect(status: int, headers) -> bool:
    if status not in (301, 302, 303, 307, 308):
        return False
    location = str(headers.get("location", "")).lower()
    return any(marker in location for marker in _LOGIN_MARKERS)


def _same_origin(a: str, b: str) -> bool:
    try:
        pa, pb = urlparse(a), urlparse(b)
    except ValueError:
        return False
    return (
        (pa.scheme or "").lower() == (pb.scheme or "").lower()
        and (pa.netloc or "").lower() == (pb.netloc or "").lower()
    )


def _diff(a: str, b: str) -> str:
    lines = list(
        difflib.unified_diff(
            a.splitlines(), b.splitlines(), fromfile="A", tofile="B", n=1
        )
    )
    return "\n".join(lines)[:MAX_DIFF_CHARS]


async def replay_pair(
    captured_a,
    captured_b,
    scope_checker,
    *,
    timeout: float = 10.0,
) -> dict:
    """Replay A's request with A's and B's identity and compare the replies."""
    url = captured_a.url
    allowed, rule = await scope_checker(url)
    if not allowed:
        raise ScopeViolation(url, rule)
    if not _same_origin(captured_a.url, captured_b.url):
        raise ValueError("A and B requests must target the same origin")

    same_identity = _identity_signature(captured_a.request_headers) == _identity_signature(
        captured_b.request_headers
    )

    headers_a = {
        str(key): str(value) for key, value in (captured_a.request_headers or {}).items()
    }
    headers_b = _identity_headers(captured_a.request_headers, captured_b.request_headers)
    body = captured_a.request_body
    method = (captured_a.method or "GET").upper()

    async with httpx.AsyncClient(
        verify=False, timeout=timeout, follow_redirects=False
    ) as client:
        resp_a = await client.request(method, url, headers=headers_a, content=body)
        # Be polite to the host: the two probes are a burst by design.
        await asyncio.sleep(0.05)
        resp_b = await client.request(method, url, headers=headers_b, content=body)

    a_bytes, b_bytes = resp_a.content, resp_b.content
    a_text = a_bytes[:MAX_COMPARE_BYTES].decode("utf-8", errors="replace")
    b_text = b_bytes[:MAX_COMPARE_BYTES].decode("utf-8", errors="replace")
    a_canon = _canonical(a_text, resp_a.headers.get("content-type"))
    b_canon = _canonical(b_text, resp_b.headers.get("content-type"))

    similarity = 1.0 if a_canon == b_canon else round(
        difflib.SequenceMatcher(None, a_canon, b_canon, autojunk=False).ratio(), 4
    )
    same_status = resp_a.status_code == resp_b.status_code
    b_login_redirect = _login_redirect(resp_b.status_code, resp_b.headers)

    reasons = []
    if not same_status:
        reasons.append(f"status differs ({resp_a.status_code} vs {resp_b.status_code})")
    if not 200 <= resp_a.status_code < 300:
        reasons.append(f"A did not succeed ({resp_a.status_code})")
    if b_login_redirect:
        reasons.append("B was redirected to a login page")
    if similarity < 0.98:
        reasons.append(f"bodies differ ({similarity:.0%} similar)")
    if abs(len(a_bytes) - len(b_bytes)) > max(32, int(len(a_bytes) * 0.02)):
        reasons.append("response sizes differ")

    suspected = bool(
        same_status
        and 200 <= resp_a.status_code < 300
        and not b_login_redirect
        and similarity >= 0.98
        and abs(len(a_bytes) - len(b_bytes)) <= max(32, int(len(a_bytes) * 0.02))
    )
    if same_identity:
        # Same principal on both sides: a similar reply proves nothing about
        # object-level authorization and must never become an IDOR finding.
        suspected = False
        reasons.insert(
            0,
            "A and B use the same identity headers; "
            "an authorization difference cannot be proven",
        )

    return {
        "url": url,
        "method": method,
        "a": {
            "status": resp_a.status_code,
            "length": len(a_bytes),
            "content_type": resp_a.headers.get("content-type"),
        },
        "b": {
            "status": resp_b.status_code,
            "length": len(b_bytes),
            "content_type": resp_b.headers.get("content-type"),
        },
        "similarity": similarity,
        "suspected": suspected,
        "reason": "; ".join(reasons) if reasons else "B received the same successful resource as A",
        "diff": _diff(a_canon, b_canon),
    }
