"""Kernel-level simulation of the AP traffic path (Linux network namespaces).

This test does not need a WiFi card and does not touch a real network. It
builds the same topology the AP creates:

    client ns ── veth ── host (AP iface, NAT, DNAT) ── veth ── server ns

and applies the exact rules `WiFiAPManager._nat_commands()` generates. Then
it proves, with the real Linux stack, that:

  1. a client TCP connection to an internet address on port 80 arrives at a
     proxy listening on 127.0.0.1, and SO_ORIGINAL_DST still reports the
     original destination;
  2. forwarded traffic reaches the uplink and is masqueraded;
  3. UDP/443 is rejected before the generic forwarding ACCEPT.

The test is skipped unless it runs as root on Linux with iproute2 and
iptables. CI runs it with sudo; it never starts hostapd, so it cannot prove
that a real WiFi driver works.
"""
import os
import shutil
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path

import pytest

from modules.wifi_ap import WiFiAPManager

SO_ORIGINAL_DST = 80  # linux/netfilter_ipv4.h

AP_IF = "nyxap0"
CLI_IF = "nyxcli0"
UP_IF = "nyxup0"
SRV_IF = "nyxsrv0"
CLI_NS = "nyxcli"
SRV_NS = "nyxsrv"
AP_ADDR = "192.168.42.1"
CLI_ADDR = "192.168.42.10"
UP_ADDR = "10.99.0.1"
SRV_ADDR = "10.99.0.2"
AP_SUBNET = "192.168.42.0/24"
PROBE_DST = "203.0.113.10"  # TEST-NET-3, never routed to the internet
IPTABLES = shutil.which("iptables") or "iptables"


def _can_run() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    if os.geteuid() != 0:
        return False
    return bool(shutil.which("ip") and shutil.which("iptables"))


pytestmark = pytest.mark.skipif(
    not _can_run(),
    reason="needs Linux, root, iproute2 and iptables",
)


def _run(cmd, check=True, timeout=20):
    return subprocess.run(
        cmd, check=check, timeout=timeout, capture_output=True, text=True
    )


def _netns_exec(namespace, cmd, timeout=20):
    return _run(["ip", "netns", "exec", namespace, *cmd], timeout=timeout)


def _cleanup():
    for rule in reversed(_RULES):
        cmd = [IPTABLES, *("-D" if part == "-A" else part for part in rule[1:])]
        subprocess.run(cmd, check=False, capture_output=True, text=True)
    for namespace in (CLI_NS, SRV_NS):
        _run(["ip", "netns", "del", namespace], check=False)
    for link in (AP_IF, UP_IF):
        _run(["ip", "link", "del", link], check=False)


def _wait_for(path: Path, expected: str, timeout: float = 8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if path.exists() and path.read_text().strip() == expected:
            return True
        time.sleep(0.05)
    return False


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class _ProxyStub:
    """Minimal stand-in for the transparent proxy on 127.0.0.1."""

    def __init__(self, port: int):
        self.port = port
        self.original_dst = None
        self.request = b""
        self.error = None
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", port))
        self._sock.listen(1)

    def serve_once(self):
        try:
            self._sock.settimeout(20)
            conn, _ = self._sock.accept()
            with conn:
                raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
                port = struct.unpack("!H", raw[2:4])[0]
                address = socket.inet_ntoa(raw[4:8])
                self.original_dst = (address, port)
                self.request = conn.recv(4096)
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n"
                    b"Connection: close\r\n\r\nnyxok"
                )
        except Exception as exc:  # pragma: no cover - surfaced by the test
            self.error = exc
        finally:
            self._sock.close()


_TCP_CLIENT = """
import socket, sys
host, port = sys.argv[1], int(sys.argv[2])
sock = socket.create_connection((host, port), timeout=8)
sock.sendall(b"GET / HTTP/1.1\\r\\nHost: probe.test\\r\\nConnection: close\\r\\n\\r\\n")
data = b""
while True:
    chunk = sock.recv(4096)
    if not chunk:
        break
    data += chunk
sys.stdout.write(data.decode("latin-1"))
"""

_UDP_CLIENT = """
import socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(4)
sock.connect((sys.argv[1], int(sys.argv[2])))
sock.send(b"probe")
try:
    sock.recv(16)
    print("received")
except OSError:
    print("blocked")
"""

_PORTAL_SERVER = """
import socket, sys
address, port, status = sys.argv[1], int(sys.argv[2]), sys.argv[3]
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((address, port))
server.listen(1)
open(status, "w").write("ready")
conn, peer = server.accept()
conn.recv(4096)
conn.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: 9\\r\\nConnection: close\\r\\n\\r\\nportalok!")
conn.close()
server.close()
open(status, "w").write("served")
"""

_NAT_SERVER = """
import socket, sys
address, port, status = sys.argv[1], int(sys.argv[2]), sys.argv[3]
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((address, port))
server.listen(1)
open(status, "w").write("ready")
conn, peer = server.accept()
conn.recv(4096)
conn.sendall(b"HTTP/1.1 200 OK\\r\\nContent-Length: 6\\r\\nConnection: close\\r\\n\\r\\nnatok!")
conn.close()
server.close()
open(status, "w").write(peer[0])
"""

_PROXY_PORT = _free_port()
_RULES = WiFiAPManager._nat_commands(
    AP_IF, UP_IF, subnet=AP_SUBNET, proxy_port=_PROXY_PORT,
    captive_portal=True, gateway=AP_ADDR,
)


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    scripts = tmp_path_factory.mktemp("ap-netns")
    (scripts / "tcp_client.py").write_text(_TCP_CLIENT)
    (scripts / "udp_client.py").write_text(_UDP_CLIENT)
    (scripts / "nat_server.py").write_text(_NAT_SERVER)
    (scripts / "portal_server.py").write_text(_PORTAL_SERVER)

    forward = Path("/proc/sys/net/ipv4/ip_forward")
    localnet = Path(f"/proc/sys/net/ipv4/conf/{AP_IF}/route_localnet")
    forward_before = forward.read_text().strip()
    localnet_before = "0"

    _cleanup()
    try:
        _run(["ip", "netns", "add", CLI_NS])
        _run(["ip", "netns", "add", SRV_NS])
        _run(["ip", "link", "add", AP_IF, "type", "veth", "peer", "name", CLI_IF])
        _run(["ip", "link", "set", CLI_IF, "netns", CLI_NS])
        _run(["ip", "link", "add", UP_IF, "type", "veth", "peer", "name", SRV_IF])
        _run(["ip", "link", "set", SRV_IF, "netns", SRV_NS])

        _run(["ip", "addr", "add", f"{AP_ADDR}/24", "dev", AP_IF])
        _run(["ip", "link", "set", AP_IF, "up"])
        _run(["ip", "addr", "add", f"{UP_ADDR}/24", "dev", UP_IF])
        _run(["ip", "link", "set", UP_IF, "up"])

        _run(["ip", "netns", "exec", CLI_NS, "ip", "link", "set", "lo", "up"])
        _run(["ip", "netns", "exec", CLI_NS, "ip", "addr", "add",
              f"{CLI_ADDR}/24", "dev", CLI_IF])
        _run(["ip", "netns", "exec", CLI_NS, "ip", "link", "set", CLI_IF, "up"])
        _run(["ip", "netns", "exec", CLI_NS, "ip", "route", "add",
              "default", "via", AP_ADDR])

        _run(["ip", "netns", "exec", SRV_NS, "ip", "link", "set", "lo", "up"])
        _run(["ip", "netns", "exec", SRV_NS, "ip", "addr", "add",
              f"{SRV_ADDR}/24", "dev", SRV_IF])
        _run(["ip", "netns", "exec", SRV_NS, "ip", "link", "set", SRV_IF, "up"])
        _run(["ip", "netns", "exec", SRV_NS, "ip", "route", "add",
              "default", "via", UP_ADDR])

        forward.write_text("1")
        localnet_before = localnet.read_text().strip()
        localnet.write_text("1")

        for rule in _RULES:
            _run([IPTABLES, *rule[1:]])
        yield scripts
    finally:
        _cleanup()
        forward.write_text(forward_before)
        try:
            localnet.write_text(localnet_before)
        except OSError:
            pass


def _client(namespace, script: Path, host: str, port: int) -> str:
    result = subprocess.run(
        ["ip", "netns", "exec", namespace, sys.executable, str(script),
         host, str(port)],
        check=False, timeout=20, capture_output=True, text=True,
    )
    if result.returncode != 0:
        raise AssertionError(f"client failed: {result.stderr.strip()}")
    return result.stdout


def test_http_is_redirected_to_loopback_proxy_with_original_dst(lab):
    stub = _ProxyStub(_PROXY_PORT)
    import threading

    thread = threading.Thread(target=stub.serve_once, daemon=True)
    thread.start()
    output = _client(CLI_NS, lab / "tcp_client.py", PROBE_DST, 80)
    thread.join(timeout=15)

    assert stub.error is None, f"proxy stub failed: {stub.error}"
    assert "nyxok" in output
    assert stub.request.startswith(b"GET / HTTP/1.1")
    assert stub.original_dst == (PROBE_DST, 80), (
        "SO_ORIGINAL_DST must still report the site the client asked for"
    )


def test_forwarded_traffic_reaches_the_uplink_masqueraded(lab):
    status = lab / "nat-status.txt"
    server = subprocess.Popen(
        [
            "ip", "netns", "exec", SRV_NS, sys.executable,
            str(lab / "nat_server.py"), SRV_ADDR, "8000", str(status),
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert _wait_for(status, "ready"), "NAT server did not start"
        output = _client(CLI_NS, lab / "tcp_client.py", SRV_ADDR, 8000)
        assert "natok!" in output
        assert _wait_for(status, UP_ADDR), (
            "the server must see the uplink address, not the client address"
        )
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()


def test_quic_is_rejected_on_the_ap_interface(lab):
    output = _client(CLI_NS, lab / "udp_client.py", PROBE_DST, 443)
    assert "blocked" in output


def test_captive_portal_on_the_gateway_is_not_dnated(lab):
    """The sign-in page must stay local: the DNAT would send it to the proxy."""
    status = lab / "portal-status.txt"
    server = subprocess.Popen(
        [sys.executable, str(lab / "portal_server.py"), AP_ADDR, "80", str(status)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        assert _wait_for(status, "ready"), "portal stub did not start on the gateway"
        output = _client(CLI_NS, lab / "tcp_client.py", AP_ADDR, 80)
        assert "portalok!" in output, (
            "traffic to the AP gateway was DNATed to the proxy instead of the portal"
        )
        assert _wait_for(status, "served")
    finally:
        server.terminate()
        try:
            server.wait(timeout=5)
        except subprocess.TimeoutExpired:
            server.kill()
