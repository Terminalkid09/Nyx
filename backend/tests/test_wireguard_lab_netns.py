"""Isolated Linux lab: real WireGuard peer -> Nyx -> transparent proxy -> lab target."""
from __future__ import annotations

import ipaddress
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path

import pytest

from core.config import settings
from core.remote_interception import (
    RemoteStartRequest,
    RemoteStopRequest,
    WireGuardInterceptionProvider,
    WireGuardKeyStore,
)
from core.roe import sign_network_policy
from core.storage.database import AsyncSessionLocal
from core.storage.models import (
    NetworkRoEProfile,
    NetworkScopeRule,
    RemoteInterceptionSession,
    RemoteRollbackJournal,
    Session,
)
from core.storage.database import AsyncSessionLocal as _AsyncSessionLocal

SO_ORIGINAL_DST = 80

HOST_IF = "nyxlab0"
PEER_IF_HOST = "nyxlabp0"
PEER_NS = "nyxpeer"
WG_IF = "nyxwg0"
WG_PEER_IF = "nyxwgpeer"
PEER_OVERLAY = "10.213.77.2"
SERVER_OVERLAY = "10.213.77.1"
OVERLAY_CIDR = "10.213.77.0/24"
HOST_LAB_ADDR = "10.250.77.1"
PEER_LAB_ADDR = "10.250.77.2"
TARGET_IP = "203.0.113.10"
OUT_OF_SCOPE_IP = "203.0.113.11"

pytestmark = pytest.mark.skipif(
    not (
        sys.platform.startswith("linux")
        and hasattr(os, "geteuid")
        and os.geteuid() == 0
        and shutil.which("ip")
        and shutil.which("iptables")
        and shutil.which("wg")
    ),
    reason="needs Linux root with iproute2, iptables and wireguard-tools",
)


def _run(cmd, check=True, timeout=30, input_text=None):
    return subprocess.run(
        cmd,
        check=check,
        timeout=timeout,
        capture_output=True,
        text=True,
        input=input_text,
    )


def _ns(namespace, cmd, check=True, timeout=30):
    return _run(["ip", "netns", "exec", namespace, *cmd], check=check, timeout=timeout)


def _free_tcp_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("0.0.0.0", 0))
        return sock.getsockname()[1]


def _wg_keypair() -> tuple[str, str]:
    private = _run(["wg", "genkey"]).stdout.strip()
    public = _run(["wg", "pubkey"], input_text=private + "\n").stdout.strip()
    return private, public


def _cleanup_topology():
    for command in (
        ["ip", "link", "del", "dev", WG_IF],
        ["ip", "link", "del", "dev", HOST_IF],
        ["ip", "netns", "del", PEER_NS],
    ):
        subprocess.run(command, check=False, capture_output=True, text=True)


@pytest.fixture(scope="module")
def lab(tmp_path_factory):
    scripts = tmp_path_factory.mktemp("wg-lab")
    _cleanup_topology()
    _run(["ip", "netns", "add", PEER_NS])
    _run(["ip", "link", "add", HOST_IF, "type", "veth", "peer", "name", PEER_IF_HOST])
    _run(["ip", "link", "set", PEER_IF_HOST, "netns", PEER_NS])
    _run(["ip", "addr", "add", f"{HOST_LAB_ADDR}/24", "dev", HOST_IF])
    _run(["ip", "link", "set", HOST_IF, "up"])
    _run(["ip", "netns", "exec", PEER_NS, "ip", "link", "set", "lo", "up"])
    _ns(PEER_NS, ["ip", "addr", "add", f"{PEER_LAB_ADDR}/24", "dev", PEER_IF_HOST])
    _ns(PEER_NS, ["ip", "link", "set", PEER_IF_HOST, "up"])
    _ns(PEER_NS, ["ip", "route", "add", "default", "via", HOST_LAB_ADDR])
    yield scripts
    _cleanup_topology()


class _LabHttpTarget:
    def __init__(self):
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(3)
                try:
                    conn.recv(4096)
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n"
                        b"Connection: close\r\n\r\nnyxwg-lab!!"
                    )
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3)


class _TransparentProxyStub:
    def __init__(self, proxy_port: int, target_port: int):
        self._sock = socket.socket()
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", proxy_port))
        self._sock.listen(10)
        self.port = proxy_port
        self.target_port = target_port
        self.observed: list[tuple[str, int]] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        self._sock.settimeout(0.5)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(5)
                try:
                    raw = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
                    port = struct.unpack("!H", raw[2:4])[0]
                    address = socket.inet_ntoa(raw[4:8])
                    self.observed.append((address, port))
                    request = conn.recv(4096)
                    if not request:
                        continue
                    upstream = socket.create_connection(
                        ("127.0.0.1", self.target_port), timeout=5
                    )
                    with upstream:
                        upstream.sendall(request)
                        data = b""
                        while True:
                            chunk = upstream.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                    conn.sendall(data)
                except OSError:
                    pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        self._thread.join(timeout=3)


def _peer_client(host: str, port: int, timeout: float = 4.0) -> str:
    script = (
        "import socket, sys\n"
        "s = socket.socket()\n"
        "s.settimeout(float(sys.argv[3]))\n"
        "try:\n"
        "    s.connect((sys.argv[1], int(sys.argv[2])))\n"
        "except OSError:\n"
        "    print('blocked'); raise SystemExit(0)\n"
        "s.sendall(b'GET / HTTP/1.1\\r\\nHost: lab\\r\\nConnection: close\\r\\n\\r\\n')\n"
        "data = b''\n"
        "while True:\n"
        "    try: chunk = s.recv(4096)\n"
        "    except OSError: break\n"
        "    if not chunk: break\n"
        "    data += chunk\n"
        "sys.stdout.write(data.decode('latin-1'))\n"
    )
    result = _ns(
        PEER_NS,
        [sys.executable, "-c", script, host, str(port), str(timeout)],
        check=False,
        timeout=int(timeout) + 15,
    )
    return result.stdout


async def _create_auth():
    session_id = uuid.uuid4()
    profile_id = uuid.uuid4()
    fields = {
        "name": "wg-lab-engagement",
        "targets": [f"{TARGET_IP}/32"],
        "exclusions": ["203.0.113.128/25"],
        "ports": [80],
        "protocols": ["tcp"],
        "window_start": None,
        "window_end": None,
        "max_peers": 2,
        "max_sessions": 2,
    }
    signature = sign_network_policy(settings.secret_key, **fields)
    async with AsyncSessionLocal() as db:
        db.add(Session(id=session_id, name=f"wg-lab-{session_id}"))
        await db.flush()
        db.add(
            NetworkScopeRule(
                id=uuid.uuid4(),
                session_id=session_id,
                enabled=True,
                name="wg-lab-scope",
                rule_type="include",
                cidr=f"{TARGET_IP}/32",
                ports=[80],
                protocols=["tcp"],
                order=0,
            )
        )
        db.add(
            NetworkRoEProfile(
                id=profile_id,
                signature=signature,
                active=True,
                **fields,
            )
        )
        await db.commit()
    return session_id, profile_id


async def _cleanup_auth(session_id, profile_id):
    from sqlalchemy import delete, select

    async with _AsyncSessionLocal() as db:
        remote_ids = list(
            (
                await db.execute(
                    select(RemoteInterceptionSession.id).where(
                        RemoteInterceptionSession.session_id == session_id
                    )
                )
            ).scalars().all()
        )
        await db.execute(
            delete(RemoteRollbackJournal).where(
                RemoteRollbackJournal.remote_session_id.in_(remote_ids)
            )
        )
        await db.execute(
            delete(RemoteInterceptionSession).where(
                RemoteInterceptionSession.session_id == session_id
            )
        )
        await db.execute(
            delete(NetworkScopeRule).where(NetworkScopeRule.session_id == session_id)
        )
        await db.execute(
            delete(NetworkRoEProfile).where(NetworkRoEProfile.id == profile_id)
        )
        await db.execute(delete(Session).where(Session.id == session_id))
        await db.commit()


async def test_real_wireguard_peer_to_transparent_proxy_and_kill_switch(lab, tmp_path):
    target = _LabHttpTarget()
    proxy_port = _free_tcp_port()
    proxy = _TransparentProxyStub(proxy_port, target.port)
    listen_port = _free_udp_port()
    peer_private, peer_public = _wg_keypair()
    key_store = WireGuardKeyStore(secret_file=tmp_path / "nyx.secret")
    provider = WireGuardInterceptionProvider(
        key_store=key_store,
        addon_attacher=None,
    )
    session_id, profile_id = await _create_auth()
    started = False
    try:
        status = await provider.start(
            RemoteStartRequest(
                session_id=session_id,
                roe_profile_id=profile_id,
                targets=[f"{TARGET_IP}/32"],
                options={
                    "interface": WG_IF,
                    "listen_port": listen_port,
                    "mtu": 1420,
                    "transparent_proxy_port": proxy_port,
                    "peer_endpoint": HOST_LAB_ADDR,
                    "overlay_cidr": OVERLAY_CIDR,
                    "peer_public_key": peer_public,
                },
            )
        )
        started = True
        assert status.active is True
        assert status.capabilities["kill_switch"] is True
        server_public = status.capabilities["server_public_key"]
        assert isinstance(server_public, str)

        peer_key_dir = Path("/etc/wireguard")
        peer_key_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(peer_key_dir, 0o700)
        key_path = peer_key_dir / "nyx-lab-peer.key"
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(peer_private + "\n")
        os.chmod(key_path, 0o600)
        _ns(
            PEER_NS,
            [
                "ip",
                "link",
                "add",
                WG_PEER_IF,
                "type",
                "wireguard",
            ],
        )
        _ns(
            PEER_NS,
            [
                "wg",
                "set",
                WG_PEER_IF,
                "private-key",
                str(key_path),
                "peer",
                server_public,
                "endpoint",
                f"{HOST_LAB_ADDR}:{listen_port}",
                "allowed-ips",
                "203.0.113.0/24",
                "persistent-keepalive",
                "5",
            ],
        )
        _ns(PEER_NS, ["ip", "addr", "add", f"{PEER_OVERLAY}/32", "dev", WG_PEER_IF])
        _ns(PEER_NS, ["ip", "link", "set", WG_PEER_IF, "mtu", "1420", "up"])
        _ns(
            PEER_NS,
            ["ip", "route", "add", "203.0.113.0/24", "dev", WG_PEER_IF],
        )
        deadline = time.time() + 8
        handshake_ok = False
        while time.time() < deadline:
            output = _run(["wg", "show", WG_IF, "latest-handshakes"]).stdout
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[1].isdigit() and int(parts[1]) > 0:
                    handshake_ok = True
                    break
            if handshake_ok:
                break
            time.sleep(0.3)
        assert handshake_ok, "WireGuard handshake did not complete"

        body = _peer_client(TARGET_IP, 80)
        assert "nyxwg-lab!!" in body, body
        assert proxy.observed, "transparent proxy did not receive the redirected flow"
        assert proxy.observed[-1] == (TARGET_IP, 80)

        blocked_port = _peer_client(TARGET_IP, 8080, timeout=2.0)
        assert "blocked" in blocked_port or "nyxwg-lab!!" not in blocked_port
        blocked_scope = _peer_client(OUT_OF_SCOPE_IP, 80, timeout=2.0)
        assert "nyxwg-lab!!" not in blocked_scope

        stop_status = await provider.stop(
            RemoteStopRequest(session_id=session_id, reason="lab teardown")
        )
        started = False
        assert stop_status.state.value == "stopped"
        assert _run(["ip", "link", "show", WG_IF], check=False).returncode != 0
        assert proxy.observed[-1] == (TARGET_IP, 80)
        after_stop = _peer_client(TARGET_IP, 80, timeout=2.0)
        assert "nyxwg-lab!!" not in after_stop
        assert key_store.get(status.remote_session_id, "server_private") is None
        assert key_store.get(status.remote_session_id, "peer_private") is None
    finally:
        if started:
            await provider.stop(RemoteStopRequest(session_id=session_id))
        _ns(PEER_NS, ["ip", "link", "del", "dev", WG_PEER_IF], check=False)
        try:
            Path("/etc/wireguard/nyx-lab-peer.key").unlink()
        except OSError:
            pass
        proxy.close()
        target.close()
        await _cleanup_auth(session_id, profile_id)
