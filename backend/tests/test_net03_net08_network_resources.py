"""Regression tests for the remaining network-layer (TT-owned) findings.

NET-03  pcap_path accepted any filesystem target (arbitrary overwrite)
NET-04  malformed stream_id raised ValueError -> HTTP 500
NET-05  snaplen unbounded
NET-06  TCPStream.frames (and the out-of-order buffer) unbounded
NET-07  QUIC connection tables never evicted
NET-08  PCAP writer leaked when the engine never started
"""
import asyncio
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError


# ── fixtures (same pattern as test_network_api.py) ─────────────────────────


@pytest.fixture
def client():
    from main import app
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def auth_headers():
    from core.api_auth import API_KEY
    return {"X-API-Key": API_KEY}


def _start_request(**overrides):
    from api.routes.network import CaptureStartRequest
    return CaptureStartRequest(interface="auto", **overrides)


def _tcp_packet(seq: int, payload: bytes = b"x", sport: int = 40000,
                dport: int = 80):
    from scapy.all import Ether, IP, TCP

    from core.network.capture import RawPacket

    return RawPacket(
        timestamp=datetime.now(),
        raw_bytes=bytes(
            Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=sport, dport=dport, flags="PA", seq=seq) / payload
        ),
        interface="eth0",
    )


# ── NET-03: pcap_path must be a bare filename under captures/ ──────────────


class TestPCAPPathValidation:
    @pytest.mark.parametrize("bad", [
        "/etc/passwd.pcap",
        "C:\\Windows\\win.ini.pcap",
        "../../etc/cron.d/evil.pcap",
        "..\\..\\evil.pcap",
        "sub/evil.pcap",
        "sub\\evil.pcap",
        "evil.txt",
        "evil.pcap:stream",
        "evil\x00.pcap",
        "",
        "a" * 140 + ".pcap",
        ".hidden.pcap",
    ])
    def test_rejects_non_filename_targets(self, bad):
        with pytest.raises(ValidationError):
            _start_request(pcap_path=bad)

    def test_accepts_bare_filename_under_capture_dir(self, tmp_path, monkeypatch):
        from api.routes import network as net

        monkeypatch.setattr(net, "CAPTURE_DIR", tmp_path / "captures")
        request = _start_request(pcap_path="session-01.pcap")
        resolved = Path(request.pcap_path)
        assert resolved.name == "session-01.pcap"
        assert resolved.parent == (tmp_path / "captures").resolve()

    def test_rejects_symlink_escaping_capture_dir(self, tmp_path, monkeypatch):
        from api.routes import network as net

        capture_dir = tmp_path / "captures"
        capture_dir.mkdir()
        outside = tmp_path / "outside.pcap"
        outside.write_bytes(b"")
        try:
            (capture_dir / "escape.pcap").symlink_to(outside)
        except (OSError, NotImplementedError):
            pytest.skip("symlinks unavailable on this platform")

        monkeypatch.setattr(net, "CAPTURE_DIR", capture_dir)
        with pytest.raises(ValidationError):
            _start_request(pcap_path="escape.pcap")

    def test_route_rejects_absolute_pcap_path(self, client, auth_headers,
                                              monkeypatch):
        import api.routes.network as net

        monkeypatch.setattr(net, "_network_engine", None)
        resp = client.post(
            "/api/network/capture/start",
            json={
                "interface": "auto",
                "pcap_path": str(Path.cwd() / "nyx.db"),
            },
            headers=auth_headers,
        )
        assert resp.status_code == 422
        assert net._network_engine is None


# ── NET-05: snaplen bounds ─────────────────────────────────────────────────


class TestSnaplenBounds:
    @pytest.mark.parametrize("bad", [0, 63, -1, 262145, 10 ** 9])
    def test_rejects_out_of_range_snaplen(self, bad):
        with pytest.raises(ValidationError):
            _start_request(snaplen=bad)

    @pytest.mark.parametrize("ok", [64, 1500, 65535, 262144])
    def test_accepts_bounded_snaplen(self, ok):
        assert _start_request(snaplen=ok).snaplen == ok


# ── NET-04: malformed stream_id is "no such stream", never a 500 ──────────


class TestStreamIdParsing:
    @pytest.mark.parametrize("stream_id", [
        "1.2.3.4-5.6.7.8-abc-80-6",
        "1.2.3.4-5.6.7.8-1000-xyz-6",
        "1.2.3.4-5.6.7.8-1000-80-http",
        "1.2.3.4-5.6.7.8-70000-80-6",
        "1.2.3.4-5.6.7.8-1000-65536-6",
        "1.2.3.4-5.6.7.8-1000-80-99",
        "1.2.3.4-5.6.7.8--80-6",
        "a-b-c-d-e-f",
    ])
    def test_malformed_ids_return_empty_not_500(self, client, auth_headers,
                                                monkeypatch, stream_id):
        from api.routes import network as net

        monkeypatch.setattr(net, "_network_engine", SimpleNamespace(
            tcp_reassembler=SimpleNamespace(get_stream=lambda ft: None),
            udp_tracker=SimpleNamespace(get_flow=lambda ft: None),
        ))

        resp = client.get(
            f"/api/network/streams/{stream_id}/frames", headers=auth_headers
        )
        assert resp.status_code == 200
        assert resp.json() == []

    def test_wellformed_unknown_id_returns_empty(self, client, auth_headers,
                                                 monkeypatch):
        from api.routes import network as net

        monkeypatch.setattr(net, "_network_engine", SimpleNamespace(
            tcp_reassembler=SimpleNamespace(get_stream=lambda ft: None),
            udp_tracker=SimpleNamespace(get_flow=lambda ft: None),
        ))

        resp = client.get(
            "/api/network/streams/1.2.3.4-5.6.7.8-40000-80-6/frames",
            headers=auth_headers,
        )
        assert resp.status_code == 200
        assert resp.json() == []


# ── NET-06: TCP frame buffer is bounded, contiguous tail retained ──────────


class TestTCPFrameBufferBound:
    def test_frames_are_trimmed_to_the_cap(self):
        from core.network.reassemble import TCPReassembler

        reassembler = TCPReassembler(max_frames_per_stream=5)
        for i in range(12):
            reassembler.feed(_tcp_packet(seq=1000 + i, payload=bytes([65 + i])))

        streams = reassembler.get_all_streams()
        assert len(streams) == 1
        stream = streams[0]
        assert len(stream.frames) == 5
        assert stream.trimmed == 7
        # Retained frames are still the contiguous tail, in order.
        assert [f.seq_start for f in stream.frames] == [1007, 1008, 1009, 1010, 1011]
        # bytes_total remains the cumulative stream size.
        assert stream.bytes_total == 12

    def test_out_of_order_buffer_is_capped(self):
        from core.network.reassemble import TCPReassembler

        reassembler = TCPReassembler(max_frames_per_stream=5)
        reassembler.feed(_tcp_packet(seq=1000, payload=b"a"))
        # A permanent hole: every later segment waits for bytes that never
        # arrive, so the holding buffer must stay bounded.
        for i in range(20):
            reassembler.feed(_tcp_packet(seq=100000 + i * 10))

        stream = reassembler.get_all_streams()[0]
        held = reassembler._out_of_order[(stream.five_tuple, True)]
        assert len(held) <= 5


# ── NET-07: QUIC connection tables are evicted and hard-capped ─────────────


class TestQUICTableBound:
    def _engine(self):
        from modules.network.engine import NetworkEngine

        return NetworkEngine(interface="eth0", adaptive=False)

    def test_idle_quic_connections_are_evicted(self):
        engine = self._engine()
        stale = (
            datetime.now() - timedelta(seconds=engine.stream_idle_timeout + 5)
        ).isoformat()
        fresh = datetime.now().isoformat()
        engine.quic_connections = {
            "old": {"conn_id": "old", "last_seen": stale, "first_seen": stale},
            "new": {"conn_id": "new", "last_seen": fresh, "first_seen": fresh},
        }
        engine._quic_frame_rows = {
            "old": {"frame_type": "quic"},
            "new": {"frame_type": "quic"},
        }
        engine._last_sweep = datetime.now() - timedelta(seconds=60)

        engine._maybe_evict_idle()

        assert set(engine.quic_connections) == {"new"}
        assert set(engine._quic_frame_rows) == {"new"}

    def test_quic_hard_cap_keeps_newest(self):
        engine = self._engine()
        engine.max_quic_connections = 2
        now = datetime.now()
        for i in range(5):
            ts = (now + timedelta(seconds=i)).isoformat()
            engine.quic_connections[f"c{i}"] = {
                "conn_id": f"c{i}", "last_seen": ts, "first_seen": ts,
            }
        engine._last_sweep = datetime.now() - timedelta(seconds=60)

        engine._maybe_evict_idle()

        assert set(engine.quic_connections) == {"c3", "c4"}


# ── NET-08: PCAP writer released even when start() never succeeded ─────────


class TestPCAPWriterRelease:
    def _engine_with_writer(self, tmp_path):
        from core.network.pcap import PCAPWriter
        from modules.network.engine import NetworkEngine

        engine = NetworkEngine(interface="eth0", adaptive=False)
        writer = PCAPWriter(str(tmp_path / "capture.pcap"))
        writer.open()
        engine.set_pcap_output(writer)
        return engine, writer

    def test_stop_closes_writer_when_engine_never_started(self, tmp_path):
        engine, writer = self._engine_with_writer(tmp_path)
        # /status and /capture/stop declare pcap_path as a string.
        assert isinstance(engine.pcap_path, str)

        asyncio.run(engine.stop())

        assert writer._fh is None
        assert engine._pcap_writer is None
        assert (tmp_path / "capture.pcap").exists()

    def test_failed_start_still_releases_writer(self, tmp_path, monkeypatch):
        engine, writer = self._engine_with_writer(tmp_path)

        def _boom():
            raise OSError("no such interface")

        monkeypatch.setattr(engine.capture, "start", _boom)
        with pytest.raises(OSError):
            asyncio.run(engine.start())

        asyncio.run(engine.stop())

        assert writer._fh is None
        assert engine._pcap_writer is None
