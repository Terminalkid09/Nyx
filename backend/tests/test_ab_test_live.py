"""Issue #10 over real sockets: same identity must never look like an IDOR.

These tests start a real local HTTP server and let the normal httpx client
send the A/B/anonymous requests. No transport mock is involved.
"""
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from modules.ab_test.service import Identity, run_comparison


class _Handler(BaseHTTPRequestHandler):
    seen: list[tuple[str, str]] = []

    def do_GET(self):  # noqa: N802 - stdlib naming
        cookie = self.headers.get("Cookie", "")
        type(self).seen.append((self.path, cookie))
        if self.path == "/private":
            if cookie in ("session=alice", "session=bob"):
                self._send(200, '{"items": [1, 2, 3]}', "application/json")
            else:
                self._send(401, "unauthorized", "text/plain")
        elif self.path == "/public":
            self._send(200, "public page", "text/plain")
        else:
            self._send(404, "not found", "text/plain")

    def _send(self, status: int, body: str, content_type: str) -> None:
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):  # keep test output clean
        pass


@pytest.fixture
def live_server():
    _Handler.seen = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}", _Handler.seen
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


@pytest.mark.asyncio
async def test_same_identity_over_real_http_is_inconclusive(live_server):
    base, seen = live_server
    result = await run_comparison(
        request={
            "method": "GET",
            "url": f"{base}/private",
            "headers": {},
            "body": None,
        },
        identity_a=Identity("alice", {"Cookie": "session=alice"}),
        # Header names are case-insensitive: same identity.
        identity_b=Identity("alice again", {"COOKIE": "session=alice"}),
    )

    assert result.verdict == "inconclusive"
    assert result.severity is None
    assert result.confidence == 0.0
    assert "same_identity_headers" in result.signals
    # Three real HTTP requests: alice, alice-again, anonymous.
    assert len(seen) == 3
    assert seen[0][1] == "session=alice"
    assert seen[1][1] == "session=alice"
    assert seen[2][1] == ""
    assert [sample.status for sample in result.samples] == [200, 200, 401]


@pytest.mark.asyncio
async def test_different_identities_with_same_body_are_still_suspected(live_server):
    base, _ = live_server
    result = await run_comparison(
        request={
            "method": "GET",
            "url": f"{base}/private",
            "headers": {},
            "body": None,
        },
        identity_a=Identity("alice", {"Cookie": "session=alice"}),
        identity_b=Identity("bob", {"Cookie": "session=bob"}),
    )

    assert result.verdict == "suspected_idor"
    assert result.severity == "high"
    assert "same_identity_headers" not in result.signals
    assert len(result.samples) == 3


@pytest.mark.asyncio
async def test_same_identity_still_reports_anonymous_access(live_server):
    """The anonymous leg is a different identity and must keep working."""
    base, _ = live_server
    result = await run_comparison(
        request={
            "method": "GET",
            "url": f"{base}/public",
            "headers": {},
            "body": None,
        },
        identity_a=Identity("alice", {"Cookie": "session=alice"}),
        identity_b=Identity("alice again", {"Cookie": "session=alice"}),
    )

    assert result.verdict == "unauthenticated_access"
    assert "same_identity_headers" in result.signals
