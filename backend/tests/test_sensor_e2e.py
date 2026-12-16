"""F-05 Nyx Sensor — real end-to-end test with the Go agent binary.

Requires NYX_SENSOR_BIN pointing at a built ``nyx-sensor`` executable. The
dedicated CI job builds it and runs this file; local runs can do the same.
It starts a real HTTP controller (uvicorn), pairs the real Go agent with a
one-time code, replays a real PCAP (one in-scope and one out-of-scope DNS
query), then verifies the controller decoded the frame with the shared network
layer pipeline and that the agent reuses its persisted token.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import httpx
import pytest

SENSOR_BIN = os.environ.get("NYX_SENSOR_BIN", "")
pytestmark = pytest.mark.skipif(
    not SENSOR_BIN or not Path(SENSOR_BIN).exists(),
    reason="set NYX_SENSOR_BIN to the built nyx-sensor binary to run the e2e test",
)


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _dns_frame(name: str, src: str, dst: str) -> bytes:
    from scapy.all import DNS, DNSQR, Ether, IP, UDP

    message = bytes(DNS(id=0x4242, rd=1, qd=DNSQR(qname=name, qtype="A")))
    return bytes(
        Ether() / IP(src=src, dst=dst) / UDP(sport=53000, dport=53) / message
    )


def _write_pcap(path: Path) -> None:
    from core.network.capture import RawPacket
    from core.network.pcap import PCAPWriter

    now = datetime.now()
    with PCAPWriter(str(path)) as writer:
        writer.write_packet(RawPacket(
            timestamp=now,
            raw_bytes=_dns_frame("e2e.example.com", "10.0.0.5", "10.0.0.53"),
            interface="eth0",
        ))
        writer.write_packet(RawPacket(
            timestamp=now,
            raw_bytes=_dns_frame("outside.example.com", "192.168.1.5", "8.8.8.8"),
            interface="eth0",
        ))


def _wait_controller(base: str, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    last_error = None
    while time.time() < deadline:
        try:
            resp = httpx.get(base + "/health", timeout=1.0)
            if resp.status_code == 200:
                return
            last_error = f"HTTP {resp.status_code}"
        except Exception as exc:  # connection refused while uvicorn boots
            last_error = exc
        time.sleep(0.2)
    raise RuntimeError(f"controller did not start: {last_error}")


def _run_sensor(*args: str) -> subprocess.CompletedProcess:
    proc = subprocess.run(
        [SENSOR_BIN, *args],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 0, f"nyx-sensor failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    return proc


def test_go_agent_pairs_filters_forwards_and_reuses_state(tmp_path):
    import uvicorn

    # Isolate the controller registry/store for this test.
    os.environ["NYX_SENSOR_STORE"] = str(tmp_path / "sensors.json")
    import api.routes.sensors as routes
    from main import app

    routes._registry = None
    routes._manager = None

    port = _free_port()
    base = f"http://127.0.0.1:{port}"
    config = uvicorn.Config(
        app, host="127.0.0.1", port=port, log_level="warning", lifespan="off"
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        _wait_controller(base)
        enrollment = httpx.post(
            base + "/api/sensors/enrollments",
            json={
                "name": "e2e-pi",
                "scope_cidrs": ["10.0.0.0/24"],
                "ports": [53],
            },
            timeout=5.0,
        )
        assert enrollment.status_code == 200, enrollment.text
        code = enrollment.json()["code"]

        pcap = tmp_path / "capture.pcap"
        _write_pcap(pcap)
        state = tmp_path / "sensor-state.json"
        spool = tmp_path / "spool"

        proc = _run_sensor(
            "-controller", base,
            "-code", code,
            "-state", str(state),
            "-spool", str(spool),
            "-pcap", str(pcap),
            "-batch", "64",
        )
        assert "paired as sensor-" in proc.stderr
        assert '"sent":1' in proc.stderr
        assert '"dropped_out_of_scope":1' in proc.stderr

        import json

        saved = json.loads(state.read_text(encoding="utf-8"))
        sensor_id = saved["sensor_id"]
        assert saved["controller"] == base
        assert saved["token"].startswith("nyxs_")
        assert saved["scope_cidrs"] == ["10.0.0.0/24"]

        listed = httpx.get(base + "/api/sensors", timeout=5.0).json()
        by_id = {s["sensor_id"]: s for s in listed}
        assert sensor_id in by_id
        sensor = by_id[sensor_id]
        assert sensor["name"] == "e2e-pi"
        assert sensor["packets_received"] == 1
        assert sensor["packets_accepted"] == 1
        assert sensor["packets_dropped_out_of_scope"] == 0

        frames = httpx.get(
            base + f"/api/sensors/{sensor_id}/frames", timeout=5.0
        ).json()
        dns = [f for f in frames if f["frame_type"] == "dns"]
        names = {
            q["name"]
            for f in dns
            for q in (f["data"].get("questions") or [])
        }
        assert names == {"e2e.example.com"}
        packets = httpx.get(
            base + f"/api/sensors/{sensor_id}/packets", timeout=5.0
        ).json()
        assert len(packets) == 1
        assert packets[0]["src"] == "10.0.0.5"
        assert packets[0]["dport"] == 53

        # Second run without -code must reuse the persisted token and pairing.
        proc2 = _run_sensor(
            "-controller", base,
            "-state", str(state),
            "-spool", str(spool),
            "-pcap", str(pcap),
        )
        assert "paired as" not in proc2.stderr
        listed2 = httpx.get(base + "/api/sensors", timeout=5.0).json()
        assert len(listed2) == 1
        assert listed2[0]["packets_received"] == 2
        assert listed2[0]["packets_accepted"] == 2
    finally:
        server.should_exit = True
        thread.join(timeout=10)
        routes._registry = None
        routes._manager = None
        os.environ.pop("NYX_SENSOR_STORE", None)
