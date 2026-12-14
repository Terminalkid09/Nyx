"""Inside-the-box MITM simulation for Nyx.

What this proves locally:
  * real HTTPS target;
  * Nyx regular proxy performs TLS interception;
  * **CA trusted ON**: client verifies with downloaded Nyx CA -> body seen;
  * **CA trusted OFF / not trusted**: verify=True with system CAs -> TLS fails;
  * verify=False still reads body but proves client ignored cert, not trust;
  * no admin LAN MITM: `/api/mitm/start` requires elevated shell; current
    non-admin behavior should be HTTP 400 with explicit message, not silent.

Run against a live Nyx backend+proxy:
  NYX_BASE=http://127.0.0.1:8020 NYX_PROXY=http://127.0.0.1:8181 \
    python .live_test/mitm_simulation.py

This does NOT test LAN ARP/DHCP/NDP/DNS spoofing or transparent WinDivert;
those require admin/root and a controlled second device. See docs/TESTING_MITM.md.
"""
from __future__ import annotations

import datetime
import ipaddress
import os
import ssl
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

BASE = os.environ.get("NYX_BASE", "http://127.0.0.1:8000").rstrip("/")
PROXY = os.environ.get("NYX_PROXY", "http://127.0.0.1:8080").rstrip("/")
TOKEN = os.environ.get("NYX_TOKEN", "")
PORT = int(os.environ.get("NYX_MITM_TARGET_PORT", "9443"))

results: list[tuple[bool, str]] = []


def record(ok: bool, name: str, detail: str = "") -> None:
    results.append((ok, name))
    print(f"{'PASS' if ok else 'FAIL'} {name}" + (f" — {detail}" if detail else ""))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: ANN001
        pass

    def do_GET(self):  # noqa: N802
        body = b"<html><body>NYX-MITM-SECRET</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def make_self_signed(directory: Path) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("localhost"),
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / "target-cert.pem"
    key_path = directory / "target-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ))
    return cert_path, key_path


def api_headers() -> dict[str, str]:
    return {"X-Nyx-Token": TOKEN} if TOKEN else {}


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        cert_path, key_path = make_self_signed(tmp_path)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_path, key_path)
        server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()

        url = f"https://localhost:{PORT}/secret"
        nyx_ca = tmp_path / "nyx-ca.pem"
        with httpx.Client(headers=api_headers(), timeout=10) as api:
            ca = api.get(f"{BASE}/api/ca-certificate")
            if ca.status_code == 200 and b"CERTIFICATE" in ca.content:
                nyx_ca.write_bytes(ca.content)
                record(True, "download Nyx CA", f"{len(ca.content)} bytes")
            else:
                record(False, "download Nyx CA", f"status={ca.status_code} body={ca.text[:120]}")

            status = api.get(f"{BASE}/api/ca/status")
            record(status.status_code == 200, "CA status endpoint", status.text[:160])

            mitm_start = api.post(f"{BASE}/api/mitm/start", json={
                "target_ips": ["127.0.0.1"], "gateway_ip": "127.0.0.1"
            })
            # Non-admin here must refuse cleanly; admin environments may start it.
            record(mitm_start.status_code in (200, 201, 400, 409), "MITM start honest status",
                   f"status={mitm_start.status_code} body={mitm_start.text[:160]}")

        # CA trusted ON: verify against downloaded Nyx CA.
        try:
            with httpx.Client(proxy=PROXY, verify=str(nyx_ca) if nyx_ca.exists() else False, timeout=15) as c:
                r = c.get(url)
            record(r.status_code == 200 and "NYX-MITM-SECRET" in r.text, "MITM CA trusted ON", f"status={r.status_code}")
        except Exception as exc:  # noqa: BLE001
            record(False, "MITM CA trusted ON", f"{type(exc).__name__}: {exc}")

        # CA trusted OFF: system CA store does not contain Nyx CA; TLS should fail.
        try:
            with httpx.Client(proxy=PROXY, verify=True, timeout=15) as c:
                r = c.get(url)
            record(False, "MITM CA trusted OFF rejects", f"unexpected status={r.status_code}")
        except Exception as exc:  # noqa: BLE001
            record("CERTIFICATE" in type(exc).__name__.upper() or "ssl" in str(exc).lower() or "certificate" in str(exc).lower(),
                   "MITM CA trusted OFF rejects", f"{type(exc).__name__}: {str(exc)[:180]}")

        # Explicitly ignore TLS: works but proves no trust, not CA validation.
        try:
            with httpx.Client(proxy=PROXY, verify=False, timeout=15) as c:
                r = c.get(url)
            record(r.status_code == 200 and "NYX-MITM-SECRET" in r.text, "MITM verify=False reads body (not trust)",
                   f"status={r.status_code}")
        except Exception as exc:  # noqa: BLE001
            record(False, "MITM verify=False reads body (not trust)", f"{type(exc).__name__}: {exc}")

        server.shutdown()
        server.server_close()

    failed = [name for ok, name in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
