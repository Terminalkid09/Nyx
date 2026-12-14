"""The AP sign-in page, exercised over a real loopback HTTP socket."""
import socket
import urllib.error
import urllib.request

import pytest

from modules.captive_portal import CaptivePortal

PEM = b"-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    # urlopen follows 302 by default. The redirect IS the captive-portal
    # signal, so the test must see the 302 itself.
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _request(port: int, path: str, host: str | None = None):
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    if host:
        request.add_header("Host", host)
    try:
        with _OPENER.open(request, timeout=5) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()


@pytest.fixture
def portal(tmp_path):
    cert = tmp_path / "ca.pem"
    cert.write_bytes(PEM)
    manager = CaptivePortal(
        gateway="127.0.0.1", ssid="Test <AP>", cert_path=cert, port=0
    )
    assert manager.start() is True
    yield manager
    manager.stop()


def test_android_probe_gets_a_redirect_to_the_portal(portal):
    status, headers, _ = _request(
        portal.port, "/generate_204", host="connectivitycheck.gstatic.com"
    )
    assert status == 302
    assert headers["Location"] == portal.url


def test_apple_and_windows_probes_are_recognised(portal):
    for path in ("/hotspot-detect.html", "/connecttest.txt", "/ncsi.txt"):
        status, headers, _ = _request(portal.port, path)
        assert status == 302, path
        assert headers["Location"] == portal.url


def test_portal_page_offers_the_ca_and_escapes_the_ssid(portal):
    status, headers, body = _request(portal.port, "/")
    assert status == 200
    assert headers["Content-Type"].startswith("text/html")
    text = body.decode()
    assert 'href="/ca"' in text
    assert "Test &lt;AP&gt;" in text
    assert "Test <AP>" not in text


def test_ca_download_returns_the_pem(portal):
    status, headers, body = _request(portal.port, "/ca")
    assert status == 200
    assert headers["Content-Type"] == "application/x-pem-file"
    assert body == PEM
    assert "attachment" in headers["Content-Disposition"]


def test_missing_certificate_is_reported_not_faked(tmp_path):
    manager = CaptivePortal(
        gateway="127.0.0.1", ssid="Nyx", cert_path=tmp_path / "absent.pem", port=0
    )
    assert manager.start() is True
    try:
        status, _, body = _request(manager.port, "/ca")
        assert status == 404
        status, _, body = _request(manager.port, "/")
        assert status == 200
        assert b"not ready" in body
    finally:
        manager.stop()


def test_unknown_path_stays_inside_the_portal(portal):
    status, headers, _ = _request(portal.port, "/wp-login.php")
    assert status == 302
    assert headers["Location"] == portal.url


def test_health_never_starts_the_sign_in_sheet(portal):
    status, _, body = _request(portal.port, "/api/health")
    assert status == 200
    assert b'"ok": true' in body


def test_busy_port_is_reported_instead_of_crashing():
    with socket.socket() as holder:
        holder.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        port = holder.getsockname()[1]
        manager = CaptivePortal(gateway="127.0.0.1", port=port)
        assert manager.start() is False
        assert manager.running is False
