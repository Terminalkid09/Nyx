"""F-05 Nyx Sensor — controller API, pairing, scope and decode integration.

These tests exercise the real FastAPI routes, the real SensorRegistry and the
real NetworkEngine pipeline: scapy-crafted frames travel through the ingest
endpoint and must appear decoded by the same protocol decoders used for local
capture and PCAP import.
"""
from __future__ import annotations

import base64
import time
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from modules.sensor.registry import (
    PairingError,
    ScopeError,
    SensorRegistry,
)
from modules.sensor.wire import extract_endpoints


def _dns_query(name: str) -> bytes:
    from scapy.all import DNS, DNSQR

    return bytes(DNS(id=0x1234, rd=1, qd=DNSQR(qname=name, qtype="A")))


def _dns_ethernet(
    name: str = "example.com",
    src: str = "10.0.0.5",
    dst: str = "10.0.0.53",
    sport: int = 53000,
    dport: int = 53,
) -> bytes:
    from scapy.all import Ether, IP, UDP

    return bytes(
        Ether()
        / IP(src=src, dst=dst)
        / UDP(sport=sport, dport=dport)
        / _dns_query(name)
    )


def _dns_raw_ipv4(
    name: str = "raw.example.com",
    src: str = "10.0.0.5",
    dst: str = "10.0.0.53",
) -> bytes:
    from scapy.all import IP, UDP

    return bytes(
        IP(src=src, dst=dst) / UDP(sport=53000, dport=53) / _dns_query(name)
    )


def _dns_ethernet_ipv6(
    name: str = "v6.example.com",
    src: str = "2001:db8::5",
    dst: str = "2001:db8::53",
) -> bytes:
    from scapy.all import Ether, IPv6, UDP

    return bytes(
        Ether()
        / IPv6(src=src, dst=dst)
        / UDP(sport=53000, dport=53)
        / _dns_query(name)
    )


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


@pytest.fixture
def client():
    from main import app

    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def auth_headers():
    from core.api_auth import API_KEY

    return {"X-API-Key": API_KEY}


@pytest.fixture
def sensors(tmp_path, monkeypatch):
    """Give every test a private registry/store and a fresh manager."""
    import api.routes.sensors as routes
    from modules.sensor.service import SensorManager

    registry = SensorRegistry(tmp_path / "sensors.json")
    manager = SensorManager(registry)
    monkeypatch.setattr(routes, "_registry", registry)
    monkeypatch.setattr(routes, "_manager", manager)
    yield registry, manager


def _enroll_and_pair(
    client,
    auth_headers,
    scope=("10.0.0.0/24",),
    ports=(53,),
    name="rpi-lab",
):
    resp = client.post(
        "/api/sensors/enrollments",
        json={"name": name, "scope_cidrs": list(scope), "ports": list(ports)},
        headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text
    enrollment = resp.json()
    pair = client.post(
        "/api/sensors/pair",
        json={"code": enrollment["code"], "agent_version": "0.1.0"},
    )
    assert pair.status_code == 200, pair.text
    return enrollment, pair.json()


def _ingest(client, token, packets):
    return client.post(
        "/api/sensors/ingest",
        json={"agent_version": "0.1.0", "packets": packets},
        headers={"X-Sensor-Token": token},
    )


class TestApiAuthBoundary:
    def test_operator_routes_require_api_key_but_sensor_routes_do_not(
        self, client, auth_headers, sensors
    ):
        # Operator routes keep the normal API key gate.
        resp = client.post(
            "/api/sensors/enrollments",
            json={"name": "x", "scope_cidrs": ["10.0.0.0/24"]},
        )
        assert resp.status_code == 401
        assert client.get("/api/sensors").status_code == 401

        # Pairing is immutable without the one-time code, but does not need
        # the operator API key: a remote sensor cannot hold it.
        assert client.post("/api/sensors/pair", json={"code": "wrong"}).status_code == 401
        assert client.post("/api/sensors/ingest", json={"packets": []}).status_code == 401
        assert client.post(
            "/api/sensors/ingest",
            json={"packets": []},
            headers={"X-Sensor-Token": "nyxs_invalid"},
        ).status_code == 401

        # A valid enrollment/pair works with auth on operator side only.
        _, paired = _enroll_and_pair(client, auth_headers)
        assert paired["token"].startswith("nyxs_")
        assert client.post(
            "/api/sensors/ingest",
            json={"packets": []},
            headers={"X-Sensor-Token": paired["token"]},
        ).status_code == 200


class TestEnrollmentAndPairing:
    def test_pairing_code_is_one_time_and_scope_bound(
        self, client, auth_headers, sensors
    ):
        enrollment, paired = _enroll_and_pair(
            client,
            auth_headers,
            scope=("10.0.0.0/24", "2001:db8::/32"),
            ports=(53, 443),
            name="edge-pi",
        )
        assert enrollment["name"] == "edge-pi"
        assert enrollment["scope_cidrs"] == ["10.0.0.0/24", "2001:db8::/32"]
        assert enrollment["ports"] == [53, 443]
        assert paired["sensor_id"].startswith("sensor-")
        assert paired["name"] == "edge-pi"
        assert paired["scope_cidrs"] == ["10.0.0.0/24", "2001:db8::/32"]
        assert paired["ports"] == [53, 443]
        assert paired["ingest_path"] == "/api/sensors/ingest"

        reused = client.post(
            "/api/sensors/pair", json={"code": enrollment["code"]}
        )
        assert reused.status_code == 401
        assert "pairing code" in reused.json()["detail"].lower()

    def test_invalid_scopes_are_rejected(self, client, auth_headers, sensors):
        cases = [
            {"name": "x", "scope_cidrs": []},
            {"name": "", "scope_cidrs": ["10.0.0.0/24"]},
            {"name": "x", "scope_cidrs": ["not-a-cidr"]},
            {"name": "x", "scope_cidrs": ["0.0.0.0/0"]},
            {"name": "x", "scope_cidrs": ["::/0"]},
            {"name": "x", "scope_cidrs": ["10.0.0.0/24"], "ports": [0]},
            {"name": "x", "scope_cidrs": ["10.0.0.0/24"], "ports": [70000]},
        ]
        for body in cases:
            resp = client.post(
                "/api/sensors/enrollments", json=body, headers=auth_headers
            )
            assert resp.status_code == 422, (body, resp.text)

    def test_expired_pairing_code_is_rejected(self, client, auth_headers, sensors):
        registry, _ = sensors
        resp = client.post(
            "/api/sensors/enrollments",
            json={"name": "expired", "scope_cidrs": ["10.0.0.0/24"]},
            headers=auth_headers,
        )
        code = resp.json()["code"]
        # Expire every pending enrollment; pair() prunes on the next call.
        for item in registry._enrollments.values():
            item["expires_at"] = time.time() - 1
        assert client.post("/api/sensors/pair", json={"code": code}).status_code == 401

    def test_registry_persists_sensors_and_token_hashes_only(self, tmp_path):
        path = tmp_path / "sensors.json"
        registry = SensorRegistry(path)
        enrollment = registry.create_enrollment(
            "persisted", ["10.0.0.0/24"], [53]
        )
        paired = registry.pair(enrollment["code"], "0.1.0")

        raw_file = path.read_text(encoding="utf-8")
        assert paired["token"] not in raw_file
        assert "token_hash" in raw_file

        reloaded = SensorRegistry(path)
        assert reloaded.authenticate(paired["token"])["sensor_id"] == paired["sensor_id"]
        assert reloaded.get(paired["sensor_id"])["scope_cidrs"] == ["10.0.0.0/24"]
        assert reloaded.authenticate("nyxs_wrong") is None
        assert reloaded.revoke(paired["sensor_id"]) is True
        assert SensorRegistry(path).list_sensors() == []

    def test_corrupt_registry_file_is_ignored(self, tmp_path):
        path = tmp_path / "sensors.json"
        path.write_text("{not json", encoding="utf-8")
        registry = SensorRegistry(path)
        assert registry.list_sensors() == []


class TestIngestAndDecodePipeline:
    def test_batch_is_scope_filtered_then_decoded_by_network_layer(
        self, client, auth_headers, sensors
    ):
        _, paired = _enroll_and_pair(
            client,
            auth_headers,
            scope=("10.0.0.0/24", "2001:db8::/32"),
            ports=(53,),
        )
        token = paired["token"]
        in_ether = _dns_ethernet("example.com")
        in_raw = _dns_raw_ipv4("raw.example.com")
        in_v6 = _dns_ethernet_ipv6("v6.example.com")
        out_ip = _dns_ethernet("outside.example.com", src="192.168.1.5", dst="8.8.8.8")
        out_port = _dns_ethernet(
            "wrongport.example.com",
            src="10.0.0.5",
            dst="10.0.0.9",
            sport=53000,
            dport=80,
        )
        ts = "2026-12-16T12:00:00Z"
        packets = [
            {"timestamp": ts, "data": _b64(in_ether), "linktype": 1},
            {"timestamp": ts, "data": _b64(in_raw), "linktype": 101},
            {"timestamp": ts, "data": _b64(in_v6), "linktype": 1},
            {"timestamp": ts, "data": _b64(out_ip), "linktype": 1},
            {"timestamp": ts, "data": _b64(out_port), "linktype": 1},
            {"timestamp": ts, "data": "not base64!!", "linktype": 1},
            {"timestamp": ts, "data": _b64(b"\x00" * 8), "linktype": 1},
        ]
        resp = _ingest(client, token, packets)
        assert resp.status_code == 200, resp.text
        result = resp.json()
        assert result["accepted"] == 3
        assert result["dropped_out_of_scope"] == 2
        assert result["dropped_invalid"] == 2
        assert result["packets_received"] == 7

        sensors_list = client.get("/api/sensors", headers=auth_headers).json()
        assert len(sensors_list) == 1
        sensor = sensors_list[0]
        assert sensor["sensor_id"] == paired["sensor_id"]
        assert sensor["online"] is True
        assert sensor["packets_received"] == 7
        assert sensor["packets_accepted"] == 3
        assert sensor["packets_dropped_out_of_scope"] == 2
        assert sensor["packets_dropped_invalid"] == 2
        assert sensor["packets_buffered"] == 3
        assert sensor["batches"] == 1
        assert sensor["bytes_received"] == len(in_ether) + len(in_raw) + len(in_v6)

        packets_resp = client.get(
            f"/api/sensors/{paired['sensor_id']}/packets",
            headers=auth_headers,
        )
        assert packets_resp.status_code == 200
        packets_out = packets_resp.json()
        assert len(packets_out) == 3
        assert {p["proto"] for p in packets_out} == {"udp"}
        assert {p["src"] for p in packets_out} == {"10.0.0.5", "2001:db8::5"}
        assert packets_out[0]["dport"] == 53

        frames_resp = client.get(
            f"/api/sensors/{paired['sensor_id']}/frames",
            headers=auth_headers,
        )
        assert frames_resp.status_code == 200
        frames = frames_resp.json()
        dns_frames = [f for f in frames if f["frame_type"] == "dns"]
        names = {
            q["name"]
            for f in dns_frames
            for q in (f["data"].get("questions") or [])
        }
        assert names == {"example.com", "raw.example.com", "v6.example.com"}
        assert all(f["five_tuple"] for f in dns_frames)
        assert client.get(
            f"/api/sensors/{paired['sensor_id']}/quic",
            headers=auth_headers,
        ).json() == []

    def test_bad_linktype_and_oversized_packet_are_dropped(
        self, client, auth_headers, sensors
    ):
        _, paired = _enroll_and_pair(client, auth_headers, ports=())
        token = paired["token"]
        frame = _dns_ethernet()
        # linktype 113 (Linux cooked) fails Pydantic validation (422) before
        # reaching the pipeline; an oversized frame passes schema (max_length
        # 400k chars) but is rejected by the service's 262144-byte cap.
        oversized = base64.b64encode(b"\x00" * 262145).decode("ascii")
        resp = _ingest(
            client,
            token,
            [
                {"timestamp": "2026-12-16T12:00:00Z", "data": _b64(frame), "linktype": 113},
            ],
        )
        assert resp.status_code == 422
        resp = _ingest(
            client,
            token,
            [
                {"timestamp": "2026-12-16T12:00:00Z", "data": _b64(frame)},
                {"timestamp": "2026-12-16T12:00:00Z", "data": oversized, "linktype": 1},
            ],
        )
        assert resp.status_code == 200
        assert resp.json()["accepted"] == 1
        assert resp.json()["dropped_invalid"] == 1

    def test_batch_size_caps_and_query_bounds(
        self, client, auth_headers, sensors, monkeypatch
    ):
        import api.routes.sensors as routes

        _, paired = _enroll_and_pair(client, auth_headers)
        token = paired["token"]
        frame = _dns_ethernet()
        # Pydantic caps packets at 512 per batch.
        too_many = [
            {"timestamp": "2026-12-16T12:00:00Z", "data": _b64(frame)}
        ] * 513
        assert _ingest(client, token, too_many).status_code == 422

        # Total batch payload cap returns 413 before any decoding.
        monkeypatch.setattr(routes, "MAX_INGEST_CHARS", 10)
        resp = _ingest(
            client,
            token,
            [
                {"timestamp": "2026-12-16T12:00:00Z", "data": _b64(frame)},
            ],
        )
        assert resp.status_code == 413

        sid = paired["sensor_id"]
        assert client.get(
            f"/api/sensors/{sid}/packets?limit=0", headers=auth_headers
        ).status_code == 422
        assert client.get(
            f"/api/sensors/{sid}/frames?limit=100000", headers=auth_headers
        ).status_code == 422

    def test_revoke_invalidates_token_and_removes_sensor(
        self, client, auth_headers, sensors
    ):
        _, paired = _enroll_and_pair(client, auth_headers)
        token = paired["token"]
        sid = paired["sensor_id"]
        ok = _ingest(
            client,
            token,
            [{"timestamp": "2026-12-16T12:00:00Z", "data": _b64(_dns_ethernet())}],
        )
        assert ok.status_code == 200

        deleted = client.delete(f"/api/sensors/{sid}", headers=auth_headers)
        assert deleted.status_code == 200
        assert deleted.json() == {"status": "revoked", "sensor_id": sid}
        assert client.get("/api/sensors", headers=auth_headers).json() == []
        assert client.delete(f"/api/sensors/{sid}", headers=auth_headers).status_code == 404
        assert _ingest(
            client, token, [{"timestamp": "2026-12-16T12:00:00Z", "data": _b64(_dns_ethernet())}]
        ).status_code == 401
        assert client.get(
            f"/api/sensors/{sid}/frames", headers=auth_headers
        ).status_code == 404

    def test_unknown_sensor_read_endpoints_return_404(self, client, auth_headers, sensors):
        assert client.get(
            "/api/sensors/sensor-doesnotexist/frames", headers=auth_headers
        ).status_code == 404
        assert client.get(
            "/api/sensors/sensor-doesnotexist/packets", headers=auth_headers
        ).status_code == 404


class TestWireHelpers:
    def test_extract_endpoints_handles_vlan_and_ipv6(self):
        vlan = bytearray(_dns_ethernet())
        # Insert 802.1Q tag (0x8100, VID 100) before the IPv4 EtherType.
        tagged = bytes(vlan[:12]) + b"\x81\x00\x00\x64" + bytes(vlan[12:])
        endpoints = extract_endpoints(tagged, 1)
        assert endpoints is not None
        assert endpoints[:2] == ("10.0.0.5", "10.0.0.53")
        assert endpoints[2:] == (53000, 53)

        v6 = extract_endpoints(_dns_ethernet_ipv6(), 1)
        assert v6 is not None
        assert v6[:2] == ("2001:db8::5", "2001:db8::53")
        assert v6[2:] == (53000, 53)

        raw = extract_endpoints(_dns_raw_ipv4(), 101)
        assert raw == ("10.0.0.5", "10.0.0.53", 53000, 53)
        assert extract_endpoints(b"\x00\x01", 1) is None

    def test_scope_errors_are_reported(self):
        with pytest.raises(ScopeError):
            SensorRegistry().create_enrollment("x", ["10.0.0.0/24"], [0])
        with pytest.raises(ScopeError):
            SensorRegistry().create_enrollment("x", ["bad"])
        registry = SensorRegistry()
        enrollment = registry.create_enrollment("x", ["10.0.0.0/24"])
        registry.revoke("missing")
        with pytest.raises(PairingError):
            registry.pair(enrollment["code"] + "tampered")
