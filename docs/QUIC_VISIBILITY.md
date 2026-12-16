# QUIC visibility (F-09)

Nyx now extracts connection metadata from QUIC Initial packets instead of
showing only version/CID. The decoder removes header protection and decrypts
only the Initial payload using the public key schedule from RFC 9001 (QUIC v1)
and RFC 9369 (QUIC v2). Handshake, 0-RTT and 1-RTT payloads stay encrypted;
application data is never decrypted.

## What becomes visible

For every QUIC connection seen in a live capture, a PCAP/PCAPNG import or a
Nyx Sensor stream:

| Field | Source | Notes |
|---|---|---|
| QUIC version / `version_name` | Long header | `v1` (0x00000001), `v2` (0x6b3343cf), draft versions retained |
| SNI | TLS ClientHello in Initial CRYPTO frames | e.g. `h3.example.com` |
| ALPN | TLS ClientHello extension | e.g. `["h3"]`, `["h3", "h3-29"]`, `["doq"]` |
| `http3` | ALPN starts with `h3` | HTTP/3 badge in the UI |
| `tls_versions` | ClientHello `supported_versions` | e.g. `["0x0304"]` (TLS 1.3); GREASE ignored |
| `initial_decrypted` | Decoder result | True once an Initial payload decrypted |

The metadata is exposed on:

- `GET /api/network/quic` — one row per connection (DCID) with `sni`, `alpn`,
  `tls_versions`, `http3`, `version_name`, `initial_decrypted`;
- `GET /api/network/frames` — aggregated `quic` frame rows and per-datagram
  Initial frames (`decrypted: true`, `sni`, `alpn`, ...);
- `GET /api/sensors/{sensor_id}/quic` — the same rows for a Nyx Sensor stream;
- the Network page — the **QUIC connections** table has SNI and ALPN columns
  plus an `HTTP/3` badge; the connection detail modal shows the same fields.

## How it works

1. **Header parsing** follows RFC 9000 (DCID Len, DCID, SCID Len, SCID,
   Token Length/Token and Length for Initial). Version 2 uses RFC 9369's packet
   type mapping (Initial is type `0b01`, Retry is `0b00`).
2. **Key derivation** uses HKDF-SHA256 from the packet's Destination
   Connection ID (or the flow's original client DCID for server Initial
   packets):
   - v1 salt `38762cf7f55934b34d179ae6a4c80cadccbb7f0a`, labels `quic key/iv/hp`;
   - v2 salt `0dede3def700a6db819381be6e269dcbf9bd2ed9`, labels `quicv2 key/iv/hp`.
   Client and server keys are both tried; a wrong direction/corrupt packet
   fails the AEAD check and is left as header-only metadata.
3. **Header protection removal**: AES-ECB with the `hp` key over the 16-byte
   sample at `pn_offset + 4`, unmasking the low 4 bits of the first byte and
   the packet number.
4. **AEAD decryption**: AES-128-GCM with the packet number XORed into the IV;
   the unprotected header is the associated data.
5. **Frame parsing**: CRYPTO frames (type `0x06`) are collected by offset and
   reassembled across packets, so a ClientHello split over several Initial
   packets is parsed once complete. Other frames (ACK, STREAM, PADDING, ...)
   are skipped safely; malformed input stops parsing without raising.
6. **ClientHello parsing**: SNI, ALPN, supported TLS versions, plus the
   `http3` flag when an ALPN protocol starts with `h3`.

The connection summary is aggregated per DCID as before: later packets update
the same row in place, and the frame list still holds one row per connection.

## Interaction with QUIC blocking

The proxy/MITM QUIC policy is unchanged:

- `drop` (default) drops UDP/443 so clients fall back to interceptable
  TCP/TLS; in that mode no QUIC traffic reaches the passive capture on that
  path;
- `allow` preserves QUIC/HTTP/3; the passive capture now shows SNI/ALPN/TLS
  versions/HTTP/3 for those connections instead of only generic QUIC counters.

PCAP import and Nyx Sensor streams are passive, so they always show the
metadata when Initial packets are present, regardless of the MITM QUIC mode.

## Limitations

- Only Initial packets are decrypted. ServerHello, certificates, HTTP/3
  requests/responses and all 1-RTT data remain encrypted and are not shown.
- A flow that starts after the client Initial (capture started mid-handshake)
  has no original DCID, so Initial decryption has no key material; header and
  packet-type counts still work.
- Retry packets have no encrypted payload to read; only their header is shown.
- QUIC v1 and v2 Initials are supported. Draft versions and unknown versions
  are decoded header-only.
- ClientHello parsing is best-effort for malformed or fragmented handshakes;
  a failed parse leaves the connection metadata empty and never raises.

## Tests

- `backend/tests/test_f09_quic_visibility.py`:
  - RFC 9001 Appendix A.1/A.2 and RFC 9369 Appendix A.1/A.2 official vectors:
    initial secret, client/server key, IV, header-protection key and full
    1200-byte protected packet; asserts SNI `example.com`, ALPN `alpn`, TLS
    version `0x0304` and v1/v2 version names;
  - OpenSSL-generated ClientHello with SNI `h3.example.test` and ALPN
    `h3`/`h3-29`, encrypted into split Initial packets using an independent
    RFC 9001 implementation in the test; verifies CRYPTO reassembly and the
    `http3` flag for v1 and v2;
  - corrupted/truncated packets fail closed (no exception, no fake metadata);
  - `NetworkEngine` + `GET /api/network/quic`, `/frames`, `/status` expose the
    metadata for a sensor/import/live flow;
  - existing QUIC tests updated to the RFC header layout.
- `frontend/src/components/__tests__/Network.test.tsx` — SNI/ALPN/HTTP/3
  table columns and connection detail modal.
