"""F-08 — offline PCAP/PCAPNG import.

Covers the hardened readers, the offline engine replay service and the
POST/DELETE /api/network/import endpoints.
"""
import struct
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from core.network.capture import RawPacket
from core.network.pcap import (
    DLT_EN10MB,
    MAX_BLOCK_LEN,
    MAX_CAPTURED_LEN,
    PCAP_MAGIC,
    PCAPFormatError,
    PCAPNG_BYTE_ORDER_MAGIC,
    PCAPNGReader,
    PCAPNGWriter,
    PCAPReader,
    PCAPWriter,
    open_capture_reader,
)
from modules.network.import_service import (
    PCAPImportError,
    PCAPImportService,
    PCAPLimitError,
    PCAPTooLargeError,
)

DNS_QUERY = (
    b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    b"\x07example\x03com\x00\x00\x01\x00\x01"
)


@pytest.fixture
def client():
    from main import app
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def auth_headers():
    from core.api_auth import API_KEY
    return {"X-API-Key": API_KEY}


@pytest.fixture(autouse=True)
def _reset_network_routes():
    """The routes keep the live/import engines in module globals."""
    import api.routes.network as net

    def _reset():
        net._network_engine = None
        net._capture_task = None
        net._last_engine = None
        net._last_meta = None
        net._import_engine = None
        net._import_meta = None

    _reset()
    yield
    _reset()


# ── capture fixtures ───────────────────────────────────────────────────────


def _tcp_packet(ts: datetime, seq: int = 1000) -> RawPacket:
    from scapy.all import Ether, IP, TCP

    return RawPacket(
        timestamp=ts,
        raw_bytes=bytes(
            Ether() / IP(src="10.0.0.1", dst="10.0.0.2")
            / TCP(sport=40000, dport=80, flags="PA", seq=seq) / b"hello"
        ),
        interface="eth0",
    )


def _dns_packet(ts: datetime) -> RawPacket:
    from scapy.all import Ether, IP, UDP

    return RawPacket(
        timestamp=ts,
        raw_bytes=bytes(
            Ether() / IP(src="10.0.0.1", dst="8.8.8.8")
            / UDP(sport=53000, dport=53) / DNS_QUERY
        ),
        interface="eth0",
    )


def _capture_bytes(path: Path, packets: list[RawPacket], pcapng: bool = False) -> bytes:
    writer_cls = PCAPNGWriter if pcapng else PCAPWriter
    with writer_cls(str(path)) as writer:
        for pkt in packets:
            writer.write_packet(pkt)
    return path.read_bytes()


def _two_packet_capture(path: Path, pcapng: bool = False) -> bytes:
    return _capture_bytes(
        path,
        [
            _tcp_packet(datetime(2020, 1, 1, 12, 0, 0)),
            _dns_packet(datetime(2020, 1, 1, 12, 0, 1)),
        ],
        pcapng=pcapng,
    )


# ── reader hardening ───────────────────────────────────────────────────────


class TestReaderHardening:
    def test_classic_and_pcapng_roundtrip(self, tmp_path):
        for suffix, pcapng, reader_cls in (
            (".pcap", False, PCAPReader),
            (".pcapng", True, PCAPNGReader),
        ):
            path = tmp_path / ("capture" + suffix)
            payload = _two_packet_capture(path, pcapng=pcapng)
            path.write_bytes(payload)

            reader = open_capture_reader(str(path))
            assert isinstance(reader, reader_cls)
            packets = list(reader.packets())
            reader.close()

            assert len(packets) == 2
            assert [len(p.raw_bytes) for p in packets] == [
                len(_tcp_packet(datetime(2020, 1, 1)).raw_bytes),
                len(_dns_packet(datetime(2020, 1, 1)).raw_bytes),
            ]

    def test_rejects_bad_magic(self, tmp_path):
        path = tmp_path / "bad.pcap"
        path.write_bytes(b"\x00" * 32)
        with pytest.raises(PCAPFormatError):
            PCAPReader(str(path)).open()

    def test_rejects_unsupported_linktype(self, tmp_path):
        path = tmp_path / "cooked.pcap"
        path.write_bytes(
            struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, 113)
        )
        with pytest.raises(PCAPFormatError):
            PCAPReader(str(path)).open()

    def test_rejects_oversized_capture_length(self, tmp_path):
        path = tmp_path / "huge.pcap"
        path.write_bytes(
            struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, DLT_EN10MB)
            + struct.pack("<IIII", 0, 0, MAX_CAPTURED_LEN + 1, MAX_CAPTURED_LEN + 1)
        )
        with pytest.raises(PCAPFormatError):
            list(PCAPReader(str(path)).packets())

    def test_rejects_truncated_packet(self, tmp_path):
        path = tmp_path / "truncated.pcap"
        path.write_bytes(
            struct.pack("<IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, 65535, DLT_EN10MB)
            + struct.pack("<IIII", 0, 0, 100, 100)
            + b"x" * 10
        )
        with pytest.raises(PCAPFormatError):
            list(PCAPReader(str(path)).packets())

    def test_rejects_pcapng_without_section_header(self, tmp_path):
        path = tmp_path / "no-shb.pcapng"
        path.write_bytes(struct.pack(">IIHHII", 1, 20, DLT_EN10MB, 0, 65535, 20))
        with pytest.raises(PCAPFormatError):
            list(PCAPNGReader(str(path)).packets())

    def test_rejects_oversized_pcapng_block(self, tmp_path):
        path = tmp_path / "huge-block.pcapng"
        shb = struct.pack(
            ">IIIHHqI", 0x0A0D0D0A, 28, PCAPNG_BYTE_ORDER_MAGIC, 1, 0, -1, 28
        )
        path.write_bytes(shb + struct.pack(">II", 6, MAX_BLOCK_LEN + 4))
        with pytest.raises(PCAPFormatError):
            list(PCAPNGReader(str(path)).packets())

    def test_rejects_pcapng_unsupported_linktype(self, tmp_path):
        path = tmp_path / "cooked.pcapng"
        with PCAPNGWriter(str(path), linktype=113) as writer:
            writer.write_packet(_tcp_packet(datetime(2020, 1, 1)))
        with pytest.raises(PCAPFormatError):
            list(PCAPNGReader(str(path)).packets())


# ── offline engine / service ───────────────────────────────────────────────


class TestImportService:
    def _import(self, tmp_path, pcapng=False, **kwargs):
        path = tmp_path / ("capture.pcapng" if pcapng else "capture.pcap")
        _two_packet_capture(path, pcapng=pcapng)
        return PCAPImportService(**kwargs).import_file(path, path.name)

    def test_replays_packets_through_the_engine(self, tmp_path):
        result = self._import(tmp_path)

        assert result.packets == 2
        assert result.streams == 1
        assert result.udp_flows == 1
        assert result.frames >= 1
        assert result.engine.offline is True
        assert result.engine.frames_emitted == result.frames

    def test_historical_streams_survive_the_idle_sweep(self, tmp_path):
        result = self._import(tmp_path)
        engine = result.engine

        # Imported timestamps are from 2020; wall-clock eviction would drop
        # everything if the offline flag were not honoured.
        engine._last_sweep = datetime.now() - timedelta(seconds=60)
        engine._maybe_evict_idle()

        assert len(engine.tcp_reassembler.get_all_streams()) == 1
        assert len(engine.udp_tracker.get_all_flows()) == 1

    def test_packet_cap(self, tmp_path):
        path = tmp_path / "capture.pcap"
        _two_packet_capture(path)
        with pytest.raises(PCAPLimitError):
            PCAPImportService(max_packets=1).import_file(path, "capture.pcap")

    def test_file_size_cap(self, tmp_path):
        path = tmp_path / "capture.pcap"
        _two_packet_capture(path)
        with pytest.raises(PCAPTooLargeError):
            PCAPImportService(max_file_bytes=10).import_file(path, "capture.pcap")

    def test_invalid_capture_is_rejected(self, tmp_path):
        path = tmp_path / "junk.pcap"
        path.write_bytes(b"this is not a pcap file")
        with pytest.raises(PCAPImportError):
            PCAPImportService().import_file(path, "junk.pcap")


# ── API ────────────────────────────────────────────────────────────────────


def _post_import(client, auth_headers, data: bytes, filename="capture.pcap"):
    return client.post(
        "/api/network/import",
        content=data,
        params={"filename": filename},
        headers={**auth_headers, "Content-Type": "application/octet-stream"},
    )


class TestImportAPI:
    def test_import_pcap_serves_the_existing_endpoints(
        self, client, auth_headers, tmp_path
    ):
        data = _two_packet_capture(tmp_path / "capture.pcap")

        resp = _post_import(client, auth_headers, data)
        assert resp.status_code == 200, resp.text
        payload = resp.json()
        assert payload["status"] == "imported"
        assert payload["packets"] == 2
        assert payload["streams"] == 1
        assert payload["udp_flows"] == 1

        status = client.get("/api/network/status", headers=auth_headers).json()
        assert status["mode"] == "import"
        assert status["running"] is False
        assert status["import_file"] == "capture.pcap"
        assert status["import_packets"] == 2

        packets = client.get("/api/network/packets", headers=auth_headers).json()
        assert len(packets) == 2
        streams = client.get("/api/network/streams", headers=auth_headers).json()
        assert len(streams) == 2  # one TCP stream + one UDP flow
        frames = client.get("/api/network/frames", headers=auth_headers).json()
        assert any(f["frame_type"] == "dns" for f in frames)

    def test_import_pcapng(self, client, auth_headers, tmp_path):
        data = _two_packet_capture(tmp_path / "capture.pcapng", pcapng=True)
        resp = _post_import(client, auth_headers, data, "capture.pcapng")
        assert resp.status_code == 200, resp.text
        assert resp.json()["packets"] == 2

    def test_clear_import_returns_to_idle(self, client, auth_headers, tmp_path):
        data = _two_packet_capture(tmp_path / "capture.pcap")
        assert _post_import(client, auth_headers, data).status_code == 200

        resp = client.delete("/api/network/import", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.json() == {"status": "cleared"}
        status = client.get("/api/network/status", headers=auth_headers).json()
        assert status["mode"] == "idle"
        assert client.get("/api/network/packets", headers=auth_headers).json() == []

    def test_rejects_import_while_capturing(
        self, client, auth_headers, tmp_path, monkeypatch
    ):
        import api.routes.network as net

        monkeypatch.setattr(net, "_network_engine", SimpleNamespace())
        data = _two_packet_capture(tmp_path / "capture.pcap")
        resp = _post_import(client, auth_headers, data)
        assert resp.status_code == 409
        assert "Stop the live capture" in resp.json()["detail"]

    def test_rejects_oversized_upload(
        self, client, auth_headers, monkeypatch
    ):
        import api.routes.network as net

        monkeypatch.setattr(net, "MAX_IMPORT_BYTES", 10)
        resp = _post_import(client, auth_headers, b"x" * 20)
        assert resp.status_code == 413

    def test_rejects_invalid_capture(self, client, auth_headers):
        resp = _post_import(client, auth_headers, b"this is not a pcap file")
        assert resp.status_code == 422
        assert "PCAP" in resp.json()["detail"]

    def test_rejects_empty_upload(self, client, auth_headers):
        resp = _post_import(client, auth_headers, b"")
        assert resp.status_code == 422

    def test_filename_is_display_only(self, client, auth_headers, tmp_path):
        data = _two_packet_capture(tmp_path / "capture.pcap")
        resp = _post_import(client, auth_headers, data, "../../evil.pcap")
        assert resp.status_code == 200, resp.text
        assert resp.json()["filename"] == "evil.pcap"
        assert not Path("evil.pcap").exists()

    def test_export_after_import(self, client, auth_headers, tmp_path):
        data = _two_packet_capture(tmp_path / "capture.pcap")
        assert _post_import(client, auth_headers, data).status_code == 200

        resp = client.get("/api/network/export", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.content[:4] == struct.pack("<I", PCAP_MAGIC)
        assert "nyx-network-capture.pcap" in resp.headers["content-disposition"]

    def test_export_pcapng_after_import(self, client, auth_headers, tmp_path):
        data = _two_packet_capture(tmp_path / "capture.pcap", pcapng=False)
        assert _post_import(client, auth_headers, data).status_code == 200

        resp = client.get("/api/network/export?format=pcapng", headers=auth_headers)
        assert resp.status_code == 200
        assert resp.content[:4] == b"\x0a\x0d\x0d\x0a"
        assert "nyx-network-capture.pcapng" in resp.headers["content-disposition"]
        assert resp.headers["content-type"].startswith("application/x-pcapng")

        out = tmp_path / "exported.pcapng"
        out.write_bytes(resp.content)
        with PCAPNGReader(str(out)) as reader:
            packets = list(reader.packets())
        assert len(packets) == 2
        assert [pkt.metadata["linktype"] for pkt in packets] == [DLT_EN10MB, DLT_EN10MB]

    def test_export_rejects_unknown_format(self, client, auth_headers):
        resp = client.get("/api/network/export?format=erf", headers=auth_headers)
        assert resp.status_code == 422
