"""Issue #6: real NetworkEngine + real AsyncSniffer on the loopback interface.

No stub engine and no fake sniffer: a real PacketCapture/AsyncSniffer is
started on the OS loopback interface with a real BPF filter, real UDP DNS
packets are sent through a real socket, and Stop goes through the real route.
The test then reads the stopped capture through the API and exports it as
.pcap, proving the snapshot survives Stop and Export works afterwards.

Environments without capture permission (no Npcap/libpcap, no CAP_NET_RAW)
skip with a clear reason. The dedicated CI live-capture job sets
NYX_REQUIRE_LIVE_CAPTURE=1 so a missing capability fails instead of skipping.
"""
import asyncio
import os
import socket
import struct
import sys
import time

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from scapy.all import conf

import api.routes.network as net_module
from api.routes.network import router
from core.network.pcap import PCAP_MAGIC, PCAPReader
from modules.network.engine import NetworkEngine

# Minimal valid DNS query for example.com A (12-byte header + question).
DNS_QUERY = (
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x07example\x03com\x00\x00\x01\x00\x01"
)


def _loopback_interface() -> str:
    """Device name accepted by scapy AsyncSniffer for the loopback adapter."""
    loopback = getattr(conf, "loopback_name", None)
    if loopback:
        return str(loopback)
    if sys.platform == "darwin":
        return "lo0"
    return "lo"


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.mark.asyncio
async def test_real_engine_and_sniffer_stop_keeps_snapshot_and_export(tmp_path):
    interface = _loopback_interface()
    port = _free_udp_port()
    filter_expr = f"udp and port {port}"

    # Start from a clean route state; other tests may have left a snapshot.
    net_module._network_engine = None
    net_module._last_engine = None
    net_module._last_meta = None
    net_module._capture_task = None
    net_module._stats_collector.reset()

    engine = NetworkEngine(
        interface=interface,
        bpf_filter=filter_expr,
        adaptive=False,
        stats_collector=net_module._stats_collector,
    )
    task = None
    try:
        try:
            await engine.start()
        except Exception as exc:
            if os.environ.get("NYX_REQUIRE_LIVE_CAPTURE") == "1":
                raise
            pytest.skip(
                f"live loopback capture unavailable on {interface!r}: {exc}"
            )

        # AsyncSniffer starts its worker in a thread; on Linux without
        # CAP_NET_RAW/libpcap the raw-socket open fails inside that thread
        # while start() itself returns normally. Detect that failure before
        # sending traffic so the regular suite skips with a clear reason while
        # the dedicated CI job (NYX_REQUIRE_LIVE_CAPTURE=1) still fails loudly.
        await asyncio.sleep(0.2)
        sniffer = getattr(engine.capture, "_sniffer", None)
        thread = getattr(sniffer, "thread", None)
        start_error = getattr(sniffer, "exception", None)
        if start_error is None and thread is not None and not thread.is_alive():
            start_error = RuntimeError("sniffer thread exited during startup")
        if start_error is not None:
            if os.environ.get("NYX_REQUIRE_LIVE_CAPTURE") == "1":
                raise AssertionError(
                    f"live loopback capture failed on {interface!r}: {start_error}"
                )
            pytest.skip(
                f"live loopback capture unavailable on {interface!r}: {start_error}"
            )

        net_module._network_engine = engine
        task = asyncio.create_task(engine.run_async())
        net_module._capture_task = task
        await asyncio.sleep(0.1)

        # Real traffic over a real UDP socket. The DNS payload also makes the
        # real DNS decoder emit a frame, not just a raw packet summary.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            for _ in range(3):
                sender.sendto(DNS_QUERY, ("127.0.0.1", port))
                await asyncio.sleep(0.05)

        deadline = time.monotonic() + 5.0
        while len(engine.recent_packets) < 3 and time.monotonic() < deadline:
            await asyncio.sleep(0.05)
        assert len(engine.recent_packets) >= 3, (
            "the real sniffer did not deliver the loopback UDP packets"
        )
        assert all(pkt["proto"] == "udp" for pkt in engine.recent_packets)
        assert all(
            pkt.get("dport") == port or pkt.get("sport") == port
            for pkt in engine.recent_packets
        )

        app = FastAPI()
        app.include_router(router)
        async with AsyncClient(
            transport=ASGITransport(app=app), base_url="http://test"
        ) as client:
            started = time.perf_counter()
            stop_response = await client.post("/api/network/capture/stop")
            stop_elapsed = time.perf_counter() - started

            assert stop_response.status_code == 200, stop_response.text
            assert stop_elapsed < 3.0, (
                f"Stop took {stop_elapsed:.2f}s with a real sniffer"
            )
            assert stop_response.json()["packets_captured"] >= 3

            status = (await client.get("/api/network/status")).json()
            assert status["running"] is False
            assert status["mode"] == "stopped"
            assert status["packets_buffered"] >= 3
            assert status["frames_buffered"] >= 1
            assert status["last_capture"]["interface"] == interface
            assert status["last_capture"]["bpf_filter"] == filter_expr
            assert status["last_capture"]["packets"] >= 3
            assert status["last_capture"]["stopped_at"]

            packets = (await client.get("/api/network/packets")).json()
            assert len(packets) >= 3
            assert all(pkt["proto"] == "udp" for pkt in packets[:3])
            assert all(
                pkt.get("dport") == port or pkt.get("sport") == port
                for pkt in packets[:3]
            )

            frames = (await client.get("/api/network/frames")).json()
            assert any(frame["frame_type"] == "dns" for frame in frames)

            streams = (await client.get("/api/network/streams")).json()
            assert any(stream["transport"] == "udp" for stream in streams)

            detail = await client.get(f"/api/network/packets/{packets[0]['seq']}")
            assert detail.status_code == 200, detail.text
            assert detail.json()["seq"] == packets[0]["seq"]

            export = await client.get("/api/network/export")
            assert export.status_code == 200, export.text
            assert export.content[:4] == struct.pack("<I", PCAP_MAGIC)
            export_path = tmp_path / "exported.pcap"
            export_path.write_bytes(export.content)
            reader = PCAPReader(str(export_path))
            try:
                exported_packets = list(reader.packets())
            finally:
                reader.close()
            assert len(exported_packets) >= 3
    finally:
        if net_module._network_engine is engine:
            net_module._network_engine = None
        if net_module._capture_task is task:
            net_module._capture_task = None
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        if engine._running:
            await engine.stop()
        net_module._last_engine = None
        net_module._last_meta = None
        net_module._stats_collector.reset()
