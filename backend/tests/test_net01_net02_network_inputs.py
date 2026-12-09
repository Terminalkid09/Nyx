"""NET-01/NET-02 regression tests.

NET-01: unbounded/negative ``limit`` values on the network read APIs broadened
the slice instead of narrowing it (``items[-0:]`` / ``items[-(-1):]``), and a
TCP stream's frame list is unbounded. Limits are now validated by FastAPI.

NET-02: an arbitrary ``bpf_filter`` string was passed straight to
libpcap/Npcap. The model now enforces length and charset before the engine is
ever constructed; the error path no longer reflects the raw exception. No real
sniffer is opened by these tests.
"""
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError


@pytest.fixture(scope="module")
def client():
    from main import app
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture(scope="module")
def auth_headers():
    from core.api_auth import API_KEY
    return {"X-API-Key": API_KEY}


# ── NET-01: limit bounds ────────────────────────────────────────────────────


@pytest.mark.parametrize("path", ["/api/network/packets", "/api/network/frames"])
@pytest.mark.parametrize("limit", [0, -1, -100])
def test_zero_or_negative_limit_rejected(client, auth_headers, path, limit):
    """0/negative used to return the whole buffer; now it is a 422."""
    resp = client.get(f"{path}?limit={limit}", headers=auth_headers)
    assert resp.status_code == 422, resp.text


@pytest.mark.parametrize(
    ("path", "max_limit"),
    [("/api/network/packets", 1000), ("/api/network/frames", 500)],
)
def test_limit_must_not_exceed_buffer_window(client, auth_headers, path, max_limit):
    """The ceiling matches the engine's bounded deque (1000 packets/500 frames)."""
    resp = client.get(f"{path}?limit={max_limit + 1}", headers=auth_headers)
    assert resp.status_code == 422, resp.text

    resp = client.get(f"{path}?limit={max_limit}", headers=auth_headers)
    assert resp.status_code == 200, resp.text


@pytest.mark.parametrize("limit", [1001, 10**30])
def test_stream_frames_limit_is_bounded(client, auth_headers, limit):
    """Stream frames were the dangerous case: TCPStream.frames has no cap."""
    url = f"/api/network/streams/nonexistent/frames?limit={limit}"
    resp = client.get(url, headers=auth_headers)
    assert resp.status_code == 422, resp.text

    resp = client.get(
        "/api/network/streams/nonexistent/frames?limit=1000",
        headers=auth_headers,
    )
    assert resp.status_code == 200, resp.text


# ── NET-02: BPF filter validation ───────────────────────────────────────────


VALID_FILTERS = [
    "",
    "tcp",
    "t",
    "tcp or udp or arp or icmp",
    "tcp port 443",
    "host 10.0.0.1",
    "udp and not port 53",
    "net 10.0.0.0/8",
    "ether src 00:11:22:33:44:55",
    "host 2001:db8::1",
    "  tcp  ",
    "t" * 512,
]

INVALID_FILTERS = [
    "x" * 513,
    # Raw length counts: stripping must not launder an oversized payload.
    " " * 600 + "tcp",
    "tcp\x00port 80",
    "tcp\nport 80",
    "tcp\rport 80",
    "tcp; rm -rf /",
    "tcp`id`",
    "tcp$(id)",
    'tcp"',
    "tcp\\",
    "tcp\u00e0",
]


@pytest.mark.parametrize("value", VALID_FILTERS)
def test_valid_bpf_filters_accepted(value):
    from api.routes.network import CaptureStartRequest

    request = CaptureStartRequest(interface="auto", bpf_filter=value)
    assert request.bpf_filter == value.strip()


@pytest.mark.parametrize("value", INVALID_FILTERS)
def test_invalid_bpf_filters_rejected_by_model(value):
    from api.routes.network import CaptureStartRequest

    with pytest.raises(ValidationError):
        CaptureStartRequest(interface="auto", bpf_filter=value)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("x" * 513, "BPF filter too long"),
        ("tcp\x00port 80", "unsupported characters"),
    ],
)
def test_start_rejects_bad_bpf_before_engine(
    client, auth_headers, monkeypatch, value, message
):
    """A rejected filter must not reach NetworkEngine/libpcap at all."""
    import api.routes.network as net_module
    import modules.network.engine as engine_module

    monkeypatch.setattr(net_module, "_network_engine", None)
    monkeypatch.setattr(net_module._live_feed, "start", lambda: None)

    def _must_not_construct(*args, **kwargs):
        raise AssertionError("NetworkEngine constructed for an invalid BPF filter")

    monkeypatch.setattr(engine_module, "NetworkEngine", _must_not_construct)

    resp = client.post(
        "/api/network/capture/start",
        json={"interface": "auto", "bpf_filter": value},
        headers=auth_headers,
    )
    assert resp.status_code == 422, resp.text
    assert message in resp.text


def test_start_failure_does_not_leak_raw_exception(
    client, auth_headers, monkeypatch
):
    """libpcap errors can carry paths; the response must stay generic."""
    import api.routes.network as net_module
    import modules.network.engine as engine_module

    class _FailingEngine:
        def __init__(self, *args, **kwargs):
            self.pcap_path = None

        def on_frame(self, callback):
            pass

        async def start(self):
            raise RuntimeError(
                r"C:\Users\secret\nyx.db: pcap_compile failed for 'tcp'"
            )

        async def stop(self):
            pass

    monkeypatch.setattr(engine_module, "NetworkEngine", _FailingEngine)
    monkeypatch.setattr(net_module, "_network_engine", None)
    monkeypatch.setattr(net_module._live_feed, "start", lambda: None)

    resp = client.post(
        "/api/network/capture/start",
        json={"interface": "auto", "bpf_filter": "tcp"},
        headers=auth_headers,
    )
    assert resp.status_code == 500, resp.text
    assert resp.json()["detail"] == (
        "Capture start failed — check the interface and BPF filter"
    )
    assert "secret" not in resp.text
    assert "nyx.db" not in resp.text
    assert "pcap_compile" not in resp.text
