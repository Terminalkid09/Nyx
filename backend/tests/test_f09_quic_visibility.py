"""F-09 QUIC visibility — Initial decryption and ClientHello metadata.

Uses the official RFC 9001 (QUIC v1) and RFC 9369 (QUIC v2) Appendix A client
Initial vectors to pin the key schedule, header-protection removal, AEAD
decryption and CRYPTO/ClientHello parsing. Also builds real Initial packets
from an OpenSSL-generated ClientHello with SNI + ALPN (HTTP/3) and verifies
the engine and API expose the metadata while keeping payloads encrypted.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import struct
import ssl
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

from core.network.capture import RawPacket
from core.network.protocols.base import FiveTuple, UDPFlow
from core.network.protocols.quic import (
    QUICDecoder,
    QUIC_V1,
    QUIC_V2,
    _initial_keys,
    _initial_secret,
    _parse_client_hello,
)
from core.network.reassemble import UDPPacket

# RFC 9001 Appendix A.2 — client Initial protected packet (1200 bytes).
RFC9001_CLIENT_INITIAL = bytes.fromhex(
    "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11"
    "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399"
    "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c"
    "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212"
    "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5"
    "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208"
    "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec"
    "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3"
    "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db"
    "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c"
    "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8"
    "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556"
    "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74"
    "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a"
    "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00"
    "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632"
    "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964"
    "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd"
    "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff"
    "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198"
    "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd"
    "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73"
    "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f"
    "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e"
    "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade"
    "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047"
    "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2"
    "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4"
    "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0"
    "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e"
    "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0"
    "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400"
    "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab"
    "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9"
    "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4"
    "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064"
    "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241"
    "e221af44860018ab0856972e194cd934"
)

# RFC 9369 Appendix A.2 — QUIC v2 client Initial protected packet (1200 bytes).
RFC9369_CLIENT_INITIAL_V2 = bytes.fromhex(
    "d76b3343cf088394c8f03e5157080000449ea0c95e82ffe67b6abcdb4298b485"
    "dd04de806071bf03dceebfa162e75d6c96058bdbfb127cdfcbf903388e99ad04"
    "9f9a3dd4425ae4d0992cfff18ecf0fdb5a842d09747052f17ac2053d21f57c5d"
    "250f2c4f0e0202b70785b7946e992e58a59ac52dea6774d4f03b55545243cf1a"
    "12834e3f249a78d395e0d18f4d766004f1a2674802a747eaa901c3f10cda5500"
    "cb9122faa9f1df66c392079a1b40f0de1c6054196a11cbea40afb6ef5253cd68"
    "18f6625efce3b6def6ba7e4b37a40f7732e093daa7d52190935b8da58976ff33"
    "12ae50b187c1433c0f028edcc4c2838b6a9bfc226ca4b4530e7a4ccee1bfa2a3"
    "d396ae5a3fb512384b2fdd851f784a65e03f2c4fbe11a53c7777c023462239dd"
    "6f7521a3f6c7d5dd3ec9b3f233773d4b46d23cc375eb198c63301c21801f6520"
    "bcfb7966fc49b393f0061d974a2706df8c4a9449f11d7f3d2dcbb90c6b877045"
    "636e7c0c0fe4eb0f697545460c806910d2c355f1d253bc9d2452aaa549e27a1f"
    "ac7cf4ed77f322e8fa894b6a83810a34b361901751a6f5eb65a0326e07de7c12"
    "16ccce2d0193f958bb3850a833f7ae432b65bc5a53975c155aa4bcb4f7b2c4e5"
    "4df16efaf6ddea94e2c50b4cd1dfe06017e0e9d02900cffe1935e0491d77ffb4"
    "fdf85290fdd893d577b1131a610ef6a5c32b2ee0293617a37cbb08b847741c3b"
    "8017c25ca9052ca1079d8b78aebd47876d330a30f6a8c6d61dd1ab5589329de7"
    "14d19d61370f8149748c72f132f0fc99f34d766c6938597040d8f9e2bb522ff9"
    "9c63a344d6a2ae8aa8e51b7b90a4a806105fcbca31506c446151adfeceb51b91"
    "abfe43960977c87471cf9ad4074d30e10d6a7f03c63bd5d4317f68ff325ba3bd"
    "80bf4dc8b52a0ba031758022eb025cdd770b44d6d6cf0670f4e990b22347a7db"
    "848265e3e5eb72dfe8299ad7481a408322cac55786e52f633b2fb6b614eaed18"
    "d703dd84045a274ae8bfa73379661388d6991fe39b0d93debb41700b41f90a15"
    "c4d526250235ddcd6776fc77bc97e7a417ebcb31600d01e57f32162a8560cacc"
    "7e27a096d37a1a86952ec71bd89a3e9a30a2a26162984d7740f81193e8238e61"
    "f6b5b984d4d3dfa033c1bb7e4f0037febf406d91c0dccf32acf423cfa1e70710"
    "10d3f270121b493ce85054ef58bada42310138fe081adb04e2bd901f2f13458b"
    "3d6758158197107c14ebb193230cd1157380aa79cae1374a7c1e5bbcb80ee23e"
    "06ebfde206bfb0fcbc0edc4ebec309661bdd908d532eb0c6adc38b7ca7331dce"
    "8dfce39ab71e7c32d318d136b6100671a1ae6a6600e3899f31f0eed19e3417d1"
    "34b90c9058f8632c798d4490da4987307cba922d61c39805d072b589bd52fdf1"
    "e86215c2d54e6670e07383a27bbffb5addf47d66aa85a0c6f9f32e59d85a44dd"
    "5d3b22dc2be80919b490437ae4f36a0ae55edf1d0b5cb4e9a3ecabee93dfc6e3"
    "8d209d0fa6536d27a5d6fbb17641cde27525d61093f1b28072d111b2b4ae5f89"
    "d5974ee12e5cf7d5da4d6a31123041f33e61407e76cffcdcfd7e19ba58cf4b53"
    "6f4c4938ae79324dc402894b44faf8afbab35282ab659d13c93f70412e85cb19"
    "9a37ddec600545473cfb5a05e08d0b209973b2172b4d21fb69745a262ccde96b"
    "a18b2faa745b6fe189cf772a9f84cbfc"
)


def _flow(payloads: list[bytes]) -> UDPFlow:
    flow = UDPFlow(five_tuple=FiveTuple("10.0.0.1", "1.1.1.1", 10000, 443, 17))
    now = datetime.now()
    for payload in payloads:
        flow.packets.append(
            UDPPacket(payload=payload, timestamp=now, length=len(payload))
        )
    return flow


class TestInitialKeySchedule:
    def test_rfc9001_v1_keys_and_secrets(self):
        dcid = bytes.fromhex("8394c8f03e515708")
        assert _initial_secret(dcid, QUIC_V1).hex() == (
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        )
        client = _initial_keys(dcid, QUIC_V1, True)
        assert client == (
            bytes.fromhex("1f369613dd76d5467730efcbe3b1a22d"),
            bytes.fromhex("fa044b2f42a3fd3b46fb255c"),
            bytes.fromhex("9f50449e04a0e810283a1e9933adedd2"),
        )
        server = _initial_keys(dcid, QUIC_V1, False)
        assert server == (
            bytes.fromhex("cf3a5331653c364c88f0f379b6067e37"),
            bytes.fromhex("0ac1493ca1905853b0bba03e"),
            bytes.fromhex("c206b8d9b9f0f37644430b490eeaa314"),
        )

    def test_rfc9369_v2_keys_and_secrets(self):
        dcid = bytes.fromhex("8394c8f03e515708")
        assert _initial_secret(dcid, QUIC_V2).hex() == (
            "2062e8b3cd8d52092614b8071d0aa1fb7c2e3ac193f78b280e72d8f5751f6aba"
        )
        client = _initial_keys(dcid, QUIC_V2, True)
        assert client == (
            bytes.fromhex("8b1a0bc121284290a29e0971b5cd045d"),
            bytes.fromhex("91f73e2351d8fa91660e909f"),
            bytes.fromhex("45b95e15235d6f45a6b19cbcb0294ba9"),
        )
        server = _initial_keys(dcid, QUIC_V2, False)
        assert server == (
            bytes.fromhex("82db637861d55e1d011f19ea71d5d2a7"),
            bytes.fromhex("dd13c276499c0249d3310652"),
            bytes.fromhex("edf6d05c83121201b436e16877593c3a"),
        )


class TestRfcInitialVectors:
    @pytest.mark.parametrize(
        "packet, version, version_name",
        [
            (RFC9001_CLIENT_INITIAL, QUIC_V1, "v1"),
            (RFC9369_CLIENT_INITIAL_V2, QUIC_V2, "v2"),
        ],
        ids=["v1", "v2"],
    )
    def test_official_client_initial_decrypts_and_exposes_metadata(
        self, packet, version, version_name
    ):
        decoder = QUICDecoder()
        flow = _flow([packet])
        assert decoder.can_decode(flow) is True

        data = decoder._parse_quic(packet)
        assert data is not None
        assert data["header_form"] == "long"
        assert data["packet_type"] == "initial"
        assert data["version"] == version
        assert data["version_name"] == version_name
        assert data["dcid"] == "8394c8f03e515708"
        assert data["scid"] == ""
        assert data["token_length"] == 0
        assert data["length"] == 1182
        assert data["packet_number_offset"] == 18
        assert data["decrypted"] is True
        assert data["sni"] == "example.com"
        assert data["alpn"] == ["alpn"]
        assert data["tls_versions"] == ["0x0304"]
        assert data["http3"] is False
        assert "_crypto_chunks" not in data

        # Per-datagram decode keeps the metadata.
        frames = list(decoder.decode(flow))
        assert len(frames) == 1
        assert frames[0].data["sni"] == "example.com"
        assert frames[0].data["decrypted"] is True

        # Aggregated per-connection summary carries it too.
        agg = list(decoder.decode(flow, aggregate=True))
        assert len(agg) == 1
        summary = agg[0].data
        assert summary["version"] == version
        assert summary["version_name"] == version_name
        assert summary["sni"] == "example.com"
        assert summary["alpn"] == ["alpn"]
        assert summary["tls_versions"] == ["0x0304"]
        assert summary["http3"] is False
        assert summary["initial_decrypted"] is True
        assert summary["packet_types"] == {"initial": 1}
        assert "example.com" in summary["note"]
        assert "_crypto" not in summary
        assert all(not k.startswith("_") for k in summary)

    def test_corrupted_initial_fails_closed_without_losing_header(self):
        corrupted = bytearray(RFC9001_CLIENT_INITIAL)
        corrupted[-1] ^= 0x01
        data = QUICDecoder()._parse_quic(bytes(corrupted))
        assert data is not None
        assert data["packet_type"] == "initial"
        assert data["dcid"] == "8394c8f03e515708"
        assert not data.get("decrypted")
        assert data.get("sni") is None
        assert "alpn" not in data

    def test_truncated_and_malformed_inputs_do_not_raise(self):
        decoder = QUICDecoder()
        for payload in (
            b"",
            b"\xc0",
            b"\xc0\x00\x00\x00\x01\x08\x00\x83\x94\xc8",
            RFC9001_CLIENT_INITIAL[:40],
            b"\x00" * 64,
        ):
            result = decoder._parse_quic(payload)
            assert result is None or isinstance(result, dict)
        assert decoder._parse_long_header(b"\xc0\x00\x00\x00\x01\x08\x00") is None
        assert _parse_client_hello(b"\x01\x00") is None
        assert _parse_client_hello(b"\x01\x00\x00\x10short") is None


# ── real ClientHello built independently (no shared crypto helpers) ─────────


def _varint(value: int) -> bytes:
    if value < 0x40:
        return bytes([value])
    if value < 0x4000:
        return (0x4000 | value).to_bytes(2, "big")
    if value < (1 << 30):
        return (0x80000000 | value).to_bytes(4, "big")
    return (0xC000000000000000 | value).to_bytes(8, "big")


def _test_hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def _test_hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def _test_keys(dcid: bytes, version: int) -> tuple[bytes, bytes, bytes]:
    salt = (
        bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")
        if version == QUIC_V2
        else bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
    )
    prefix = b"quicv2" if version == QUIC_V2 else b"quic"

    def label(secret: bytes, text: bytes, length: int) -> bytes:
        full = b"tls13 " + text
        info = struct.pack("!H", length) + bytes([len(full)]) + full + b"\x00"
        return _test_hkdf_expand(secret, info, length)

    secret = _test_hkdf_extract(salt, dcid)
    traffic = label(secret, b"client in", 32)
    return (
        label(traffic, prefix + b" key", 16),
        label(traffic, prefix + b" iv", 12),
        label(traffic, prefix + b" hp", 16),
    )


def _build_client_initial(
    dcid: bytes,
    scid: bytes,
    packet_number: int,
    crypto_offset: int,
    crypto_data: bytes,
    version: int = QUIC_V1,
    payload_pad: int = 1100,
) -> bytes:
    """Build a protected QUIC Initial packet from scratch (RFC 9001 §5)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key, iv, hp = _test_keys(dcid, version)
    payload = (
        b"\x06"
        + _varint(crypto_offset)
        + _varint(len(crypto_data))
        + crypto_data
    )
    if len(payload) < payload_pad:
        payload += b"\x00" * (payload_pad - len(payload))
    pn_len = 2
    pn_bytes = packet_number.to_bytes(pn_len, "big")
    type_bits = 0x10 if version == QUIC_V2 else 0x00
    first = 0xC0 | type_bits | (pn_len - 1)
    header = (
        bytes([first])
        + version.to_bytes(4, "big")
        + bytes([len(dcid)]) + dcid
        + bytes([len(scid)]) + scid
        + _varint(0)  # token length
    )
    length = pn_len + len(payload) + 16
    header += _varint(length)
    pn_offset = len(header)
    aad = header + pn_bytes
    nonce = bytes(
        a ^ b
        for a, b in zip(iv, b"\x00" * (12 - pn_len) + pn_bytes)
    )
    ciphertext = AESGCM(key).encrypt(nonce, payload, aad)
    packet = bytearray(aad + ciphertext)
    sample = bytes(packet[pn_offset + 4:pn_offset + 20])
    encryptor = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = encryptor.update(sample) + encryptor.finalize()
    packet[0] ^= mask[0] & 0x0F
    for i in range(pn_len):
        packet[pn_offset + i] ^= mask[1 + i]
    return bytes(packet)


def _real_client_hello(sni: str, alpns: list[str]) -> bytes:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.set_alpn_protocols(alpns)
    incoming = ssl.MemoryBIO()
    outgoing = ssl.MemoryBIO()
    sslobj = ctx.wrap_bio(incoming, outgoing, server_hostname=sni)
    try:
        sslobj.do_handshake()
    except ssl.SSLWantReadError:
        pass
    data = outgoing.read()
    # OpenSSL may emit TLS record headers in the memory BIO; strip them.
    if data and data[0] == 0x16:
        raw = bytearray()
        cursor = 0
        while cursor + 5 <= len(data):
            record_len = int.from_bytes(data[cursor + 3:cursor + 5], "big")
            raw.extend(data[cursor + 5:cursor + 5 + record_len])
            cursor += 5 + record_len
        data = bytes(raw)
    assert data and data[0] == 0x01, "OpenSSL did not emit a ClientHello handshake message"
    return data


class TestRealClientHelloAndSplitInitial:
    def test_split_initial_reassembles_sni_alpn_h3(self):
        dcid = bytes.fromhex("0102030405060708")
        hello = _real_client_hello("h3.example.test", ["h3", "h3-29"])
        assert b"h3.example.test" in hello
        split = len(hello) // 2
        first = _build_client_initial(dcid, b"", 0, 0, hello[:split])
        second = _build_client_initial(dcid, b"", 1, split, hello[split:])
        decoder = QUICDecoder()
        flow = _flow([first, second])
        assert decoder.can_decode(flow) is True

        # After just the first packet the ClientHello is incomplete.
        first_only = list(decoder.decode(_flow([first]), aggregate=True))
        assert len(first_only) == 1
        assert first_only[0].data["initial_decrypted"] is True
        assert first_only[0].data["sni"] is None
        assert first_only[0].data["alpn"] == []

        # The aggregated decoder reassembles CRYPTO chunks across packets.
        agg = list(decoder.decode(flow, aggregate=True))
        assert len(agg) == 1
        data = agg[0].data
        assert data["version"] == QUIC_V1
        assert data["version_name"] == "v1"
        assert data["sni"] == "h3.example.test"
        assert data["alpn"] == ["h3", "h3-29"]
        assert data["http3"] is True
        assert "0x0304" in data["tls_versions"]  # TLS 1.3 offered
        assert data["packet_types"] == {"initial": 2}
        assert data["packet_count"] == 2
        assert data["initial_decrypted"] is True

    def test_split_initial_v2_uses_v2_key_schedule(self):
        dcid = bytes.fromhex("a1a2a3a4a5a6a7a8")
        hello = _real_client_hello("v2.example.test", ["h3"])
        split = len(hello) // 2
        first = _build_client_initial(
            dcid, b"", 0, 0, hello[:split], version=QUIC_V2
        )
        second = _build_client_initial(
            dcid, b"", 1, split, hello[split:], version=QUIC_V2
        )
        agg = list(QUICDecoder().decode(_flow([first, second]), aggregate=True))
        assert len(agg) == 1
        data = agg[0].data
        assert data["version"] == QUIC_V2
        assert data["version_name"] == "v2"
        assert data["sni"] == "v2.example.test"
        assert data["alpn"] == ["h3"]
        assert data["http3"] is True
        assert data["initial_decrypted"] is True

    def test_wrong_key_or_corrupt_crypto_does_not_crash(self):
        # A hand-built ClientHello payload truncated inside its extensions
        # must parse as None, not raise.
        hello = bytearray(_real_client_hello("x.example.test", ["h3"]))
        hello = hello[:40]
        assert _parse_client_hello(bytes(hello)) is None
        # Alter the DCID after protection so keys no longer match.
        packet = bytearray(
            _build_client_initial(bytes.fromhex("0102030405060708"), b"", 0, 0, _real_client_hello("a.test", ["h3"]))
        )
        packet[10] ^= 0xFF
        data = QUICDecoder()._parse_quic(bytes(packet))
        assert data is not None
        assert not data.get("decrypted")


class TestEngineAndApiExposure:
    @pytest.fixture
    def client(self):
        from main import app

        return TestClient(app, raise_server_exceptions=False)

    @pytest.fixture
    def auth_headers(self):
        from core.api_auth import API_KEY

        return {"X-API-Key": API_KEY}

    def _udp_packets(self, payloads: list[bytes]) -> list[RawPacket]:
        from scapy.all import Ether, IP, UDP

        now = datetime.now()
        return [
            RawPacket(
                timestamp=now,
                raw_bytes=bytes(
                    Ether()
                    / IP(src="10.0.0.1", dst="1.1.1.1")
                    / UDP(sport=50000, dport=443)
                    / payload
                ),
                interface="eth0",
            )
            for payload in payloads
        ]

    def test_engine_quic_connection_and_api_expose_initial_metadata(
        self, client, auth_headers, monkeypatch
    ):
        from modules.network.engine import NetworkEngine
        import api.routes.network as net

        dcid = bytes.fromhex("0102030405060708")
        hello = _real_client_hello("h3.example.test", ["h3"])
        split = len(hello) // 2
        first = _build_client_initial(dcid, b"", 0, 0, hello[:split])
        second = _build_client_initial(dcid, b"", 1, split, hello[split:])
        engine = NetworkEngine(interface="eth0")
        for pkt in self._udp_packets([first, second]):
            asyncio.run(engine._handle_packet(pkt))

        conn = engine.quic_connections[dcid.hex()]
        assert conn["version"] == QUIC_V1
        assert conn["version_name"] == "v1"
        assert conn["sni"] == "h3.example.test"
        assert conn["alpn"] == ["h3"]
        assert conn["http3"] is True
        assert conn["tls_versions"]
        assert conn["initial_decrypted"] is True
        assert conn["packet_count"] == 2

        quic_frames = [
            f for f in engine.recent_frames if f["frame_type"] == "quic"
        ]
        assert len(quic_frames) == 1
        assert quic_frames[0]["data"]["sni"] == "h3.example.test"
        assert quic_frames[0]["data"]["alpn"] == ["h3"]
        assert quic_frames[0]["data"]["http3"] is True

        monkeypatch.setattr(net, "_network_engine", engine)
        monkeypatch.setattr(net, "_last_engine", None)
        monkeypatch.setattr(net, "_import_engine", None)
        monkeypatch.setattr(net, "_import_meta", None)

        resp = client.get("/api/network/quic", headers=auth_headers)
        assert resp.status_code == 200
        rows = resp.json()
        assert len(rows) == 1
        row = rows[0]
        assert row["conn_id"] == dcid.hex()
        assert row["sni"] == "h3.example.test"
        assert row["alpn"] == ["h3"]
        assert row["http3"] is True
        assert row["version_name"] == "v1"
        assert row["initial_decrypted"] is True

        status = client.get("/api/network/status", headers=auth_headers).json()
        assert status["quic_connections"] == 1

        frames = client.get("/api/network/frames", headers=auth_headers).json()
        assert any(
            f["frame_type"] == "quic"
            and f["data"].get("sni") == "h3.example.test"
            for f in frames
        )

    def test_rfc_vector_through_engine_aggregation(self):
        from modules.network.engine import NetworkEngine

        engine = NetworkEngine(interface="eth0")
        pkt = RawPacket(
            timestamp=datetime.now(),
            raw_bytes=self._udp_packets([RFC9001_CLIENT_INITIAL])[0].raw_bytes,
            interface="eth0",
        )
        asyncio.run(engine._handle_packet(pkt))
        conn = engine.quic_connections["8394c8f03e515708"]
        assert conn["sni"] == "example.com"
        assert conn["alpn"] == ["alpn"]
        assert conn["initial_decrypted"] is True
