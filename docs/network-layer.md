# Network layer — live capture, PCAP import and sensors

The network layer has three inputs that share one decode pipeline:

- **live capture** — scapy `AsyncSniffer` on an interface (see `core/network/capture.py`);
- **offline import** — a `.pcap`/`.pcapng` file replayed through the same engine;
- **remote sensor** (F-05) — raw frames forwarded by a paired Go agent (see
  [`NYX_SENSOR.md`](NYX_SENSOR.md) and `/api/sensors/*`; the **Sensors** page at
  `/sensors` pairs, monitors, inspects and revokes agents).

All produce the same `/api/network/packets`, `/frames`, `/streams` and `/quic`
payloads (sensor data lives under `/api/sensors/{id}/packets|frames|quic`), so
the UI and decoders do not need separate code paths.

## Offline import (F-08)

### Endpoints

| Method | Path | Body | Result |
|---|---|---|---|
| `POST` | `/api/network/import?filename=run.pcap` | raw capture bytes (`application/octet-stream`) | `200` with `packets`, `frames`, `streams`, `udp_flows`, `duration_ms` |
| `DELETE` | `/api/network/import` | — | drops the import, lists return to idle |

Errors: `409` if a live capture is running (stop it first), `413` above the
size cap, `422` for empty, truncated, corrupt or unsupported captures.

The `filename` query parameter is a **display label only**. It is sanitised to
a basename and never used as a filesystem path; the upload goes to a private
temporary file that is deleted after parsing.

### Limits

| Limit | Value |
|---|---|
| Upload size | 50 MB |
| Packets per import | 200,000 |
| Parse time budget | 30 s |
| Captured bytes per packet | 262,144 (libpcap `MAXIMUM_SNAPLEN`) |
| pcapng block size | 16 MB |
| Link types | Ethernet (`DLT_EN10MB`), bare IP (`DLT_RAW`) |

### Formats

- **Classic PCAP**: microsecond and nanosecond magic, both byte orders.
- **PCAPNG**: Section Header, Interface Description, Enhanced Packet and Simple
  Packet blocks, both byte orders, `if_tsresol` honoured. Unknown block types
  are skipped as the format requires.

Truncated headers/data, invalid magic, unknown interfaces, oversized capture
lengths and out-of-range timestamps raise `PCAPFormatError` instead of
allocating attacker-controlled sizes or returning a 500.

### Offline engine semantics

- `NetworkEngine(offline=True)` never starts a sniffer and refuses `start()`.
- Wall-clock idle eviction is disabled: imported packets keep their original
  timestamps, so a capture from last year is not dropped on the first sweep.
- The import engine has its own `StatsCollector`; live counters are untouched.
- Read endpoints and `/export` serve the import engine only while no live
  capture is running. Starting a capture clears the import.
- Imported frames are **not** pushed to the live WebSocket feed.

## Export (PCAP / PCAPNG)

`GET /api/network/export` downloads the buffered packets of the active source
(live capture, last stopped capture or PCAP import). `format` selects the
container: `pcap` (default) writes classic PCAP; `pcapng` writes PCAPNG with a
Section Header Block, one Ethernet Interface Description Block and Enhanced
Packet Blocks. Unknown formats return `422`; an empty buffer returns `404`.

The Network page exposes **Export .pcap** and **Export .pcapng** links that use
the same endpoint. The downloads stay available until a new capture starts.

## Decoded protocols

The offline path reuses the live decoders: DNS, DHCP, DHCPv6, ARP, ICMP,
ICMPv6, STP, IGMP, SMB and QUIC (aggregated per DCID). DNS is decoded on
UDP/TCP 53, UDP 5353 (mDNS) and UDP 5355 (LLMNR); each DNS frame carries a
`service` field (`dns`, `mdns`, `llmnr`) derived from the flow ports, and DNS
over TCP is limited to port 53. DHCPv6 on UDP 546/547 is metadata-only: message
type/name, 24-bit transaction ID as hex and client/server DUID hex (DUIDs are
capped at 130 bytes); leases, IA options and payloads are not stored. ICMPv6 is decoded at packet level with NDP and
Router Advertisement metadata (type, code, type name, target, prefix, flags,
router lifetime, MTU and option types). Packet summaries keep the transport in
`proto` and add `service` (`dns`, `mdns`, `llmnr`, `dhcp`, `dhcpv6`, `quic`,
`smb`) when the ports identify a known service; L2/non-port protocols use
`proto` `stp` and `igmp`. IPv6 packet summaries include `src`/`dst`,
`next_header` and `hop_limit`; IPv6 datagrams without a decoded transport,
ICMPv6 or IGMP layer use `proto` `ipv6` (IPv6 TCP/UDP stay `tcp`/`udp` and
ICMPv6 stays `icmpv6`). STP configuration and topology-change BPDUs on 802.3
LLC (DSAP/SSAP 0x42, control 3) expose root/bridge IDs, priorities, path cost,
port, timers and topology-change flags. STP is L2-only: BPDUs may not appear
on Wi-Fi adapters or on interfaces that are not bridged, because access points
and switches commonly terminate them locally. IGMP, NDP and DHCPv6 likewise
need an interface that sees the segment's link-local traffic. IGMP v1/v2/v3 queries, reports and
leaves expose version, groups, v3 querier fields and group records; source
lists are capped at 64 addresses with the full count preserved and no payload
is stored. SMB over TCP 139/445 is
decoded metadata-only from NetBIOS-framed SMB1/SMB2 messages: dialect,
command/status counts, message/byte counts, username/domain and share names
are aggregated into one live row and `GET /api/network/smb` (sensor parity:
`GET /api/sensors/{id}/smb`); payloads and file names are not stored. QUIC
Initial packets are
decrypted (v1/v2) to expose SNI, ALPN, TLS versions and HTTP/3 without touching
application data — see [`QUIC_VISIBILITY.md`](QUIC_VISIBILITY.md). TCP streams
are reassembled with out-of-order handling and per-stream memory bounds (500
frames). HTTP/TLS are intentionally not parsed here — mitmproxy owns those flows
and the UI links to the Proxy tab.

## Network UI controls and visual filter

The Network page keeps the default capture expression unchanged
(`tcp or udp or icmp or arp`). Six opt-in LAN protocol toggles are off by
default and append their own BPF token when enabled: IPv6/ICMPv6
(`ip6 or icmp6`), DNS (UDP/TCP 53, UDP 5353, UDP 5355), DHCP/DHCPv6
(UDP 67/68/546/547), SMB (TCP 139/445), STP (802.3 LLC BPDU) and IGMP. The
**LAN protocols** preset enables all ten toggles in one click; the composed
expression is still sent as `bpf_filter` on Start Capture, and Advanced BPF
remains available for raw expressions. IPv6 summary fields (`next_header`,
`hop_limit`) are included in the loaded packet payloads and searchable through
the visual filter.

The loaded Packets and Decoded frames lists have a client-side visual filter:
protocol chips (`all`, `tcp`, `udp`, `icmp`, `arp`, `icmpv6`, `dns`, `dhcp`,
`smb`, `stp`, `igmp`, `quic`) plus a free-text field. Streams are filtered by
IP and port text. Filtering operates entirely on data already loaded from the
backend: it makes no additional API calls, and cleared/empty filters restore
the original lists and counts. DNS frames display their `service` label
(`mDNS`, `LLMNR`) and the frame summaries cover ICMPv6, DHCPv6, STP, IGMP,
SMB and QUIC frames.

## Issue #7 traceability matrix

| Requirement (Issue #7) | Implementation | Tests | Status |
|---|---|---|---|
| IPv6 capture with the `ip6` preset in the LAN preset; src/dst, next header, hop limit and NDP/RA summary | `NetworkEngine._summarize` in `backend/modules/network/engine.py`; `ICMPv6Decoder` in `backend/core/network/protocols/scapy_adapters.py`; `CAPTURE_BPF` in `frontend/src/components/Network/Network.tsx` | `TestIPv6PacketSummaryAndEngine` in `backend/tests/test_network_protocol_coverage.py`; toggle/preset tests in `frontend/src/components/__tests__/Network.test.tsx` | Unit and UI tests pass |
| ICMPv6/NDP/RA decoded frames (type/code, echo, NS/NA, RA flags, prefix, MTU, lifetime) | `ICMPv6Decoder` (`frame_type="icmpv6"`) | `TestICMPv6Decoder`, `TestIPv6PacketSummaryAndEngine` | Unit tests pass |
| DNS kept, plus mDNS (5353) and LLMNR (5355) service labels | `DNSDecoder` (`ports = {53, 5353, 5355}`, `service`) | `TestDNSServiceLabels`, `test_network_protocol_coverage.py::TestNetworkProtocolCoverageAPI` | Unit/API tests pass |
| DHCP kept; DHCPv6 (546/547) metadata-only | `DHCPv6Decoder` in `scapy_adapters.py` | `TestDHCPv6Decoder`, `TestNetworkProtocolCoverageAPI` | Unit/API tests pass |
| SMB (139/445) metadata-only, aggregation and API | `SMBDecoder` in `backend/core/network/protocols/smb.py`; `GET /api/network/smb`, `GET /api/sensors/{id}/smb` | `TestSMBDecoder`, `TestSMBEngineAndAPI`, sensor API tests | Unit/API tests pass |
| STP and IGMP BPF presets, packet `proto` and decoded fields | `STPDecoder`, `IGMPDecoder`, `NetworkEngine._summarize` | `TestSTPDecoder`, `TestIGMPDecoder`, `TestNetworkProtocolCoverageAPI` | Unit/API tests pass |
| Default filter unchanged (`tcp or udp or arp or icmp`), expanded set opt-in, six UI toggles + **LAN protocols** preset | `backend/modules/network/engine.py` default; `frontend/src/components/Network/Network.tsx` | `test_default_bpf_filter_is_unchanged`, `test_capture_start_accepts_new_protocol_filters`, `Network.test.tsx` toggle/preset tests | Unit and UI tests pass |
| Client-side visual filter (protocol chips + text on loaded packets/frames; streams by IP/port; no extra API calls) | `Network.tsx` (`packetMatchesFilter`, `frameMatchesFilter`, `streamMatchesFilter`) | `Network.test.tsx` visual-filter tests | UI tests pass |
| Existing protocol regression and no duplicate frames | Shared engine pipeline, `test_network_layer.py`, sensor suites | Full backend suite (1,918 passed, 71 skipped) and frontend suite (85 passed) on 23 December 2026 | Local suites pass |

All new paths were exercised with Scapy-crafted packets and React unit tests,
not with live LAN traffic. Real STP/IGMP/SMB/DHCPv6/ICMPv6 capture and
libpcap/Npcap compilation of the new BPF expressions remain unverified; the
UI sends the composed expression to the existing capture validator and the
backend tests check that each new filter is accepted by `CaptureStartRequest`.

## Tests

- `backend/tests/test_network_layer.py` — capture, reassembly, PCAP writers.
- `backend/tests/test_f08_pcap_import.py` — reader hardening, PCAPNG,
  import service, API, offline semantics and PCAP/PCAPNG export.
- `backend/tests/test_f09_quic_visibility.py` — RFC 9001/9369 Initial vectors,
  OpenSSL ClientHello split across Initial packets, engine/API metadata.
- `backend/tests/test_network_protocol_coverage.py` — expanded passive
  coverage: ICMPv6/NDP/RA, IPv6 summary metadata and presets, STP BPDUs, IGMP
  v1/v2/v3, DNS service labels (mDNS/LLMNR), DHCPv6 metadata, SMB1/SMB2
  aggregation and the shared packet-summary service labels.
- `backend/tests/test_decoder_fuzz.py` — Hypothesis property tests feed
  arbitrary payloads to DNS/DHCP/DHCPv6/QUIC/SMB, packet-level decoders and
  PCAP/PCAPNG readers; malformed input must never raise or break decoding.
- `backend/tests/test_sensor_api.py` / `test_sensor_e2e.py` — Nyx Sensor
  pairing, scope, forwarding and shared decoder integration.
- `frontend/src/components/__tests__/Network.test.tsx` — import button,
  raw-body upload, offline banner, passive LAN protocol toggles, the LAN
  protocols preset, opt-in BPF composition and the client-side visual filter
  (no extra API calls).
- `frontend/src/components/__tests__/Sensors.test.tsx` — Sensors page: pairing
  form and validation, paired sensor list, packet/frame/QUIC/SMB detail tabs
  and two-step revoke.
