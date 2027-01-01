# Nyx Sensor (F-05)

Nyx Sensor extends passive visibility to a second machine or a Raspberry Pi in
another network segment. The **Go agent** (`sensor/`) captures packets, applies
the engagement scope locally, and forwards raw frames to the Nyx controller.
On the controller, each paired sensor gets its own `NetworkEngine` pipeline, so
sensor frames are decoded by the same decoders (DNS, DHCP, ARP, ICMP, QUIC, TCP
reassembly) and keep the same packet/frame/QUIC shapes as local capture and
PCAP import.

> **Scope of this first version.** Passive capture only: no active probes.
> Live capture uses Linux `AF_PACKET`; PCAP replay works on any OS. TLS is not
> decrypted — the sensor sees endpoints and plaintext protocol metadata, the
> same as the local Network page. Traffic between sensor and controller is
> authenticated with a per-sensor bearer token over HTTP: run it on a private
> network, VPN or a TLS-terminating reverse proxy.

---

## Architecture

```
┌──────────────────────────┐          ┌──────────────────────────────────┐
│ sensor (Go, second LAN)  │          │ Nyx controller (FastAPI)         │
│                          │  1. pair │                                  │
│ AF_PACKET / PCAP replay  │ ───────► │ POST /api/sensors/pair           │
│   │                      │ ◄─────── │  (one-time code → sensor token)  │
│   ▼                      │          │                                  │
│ packet.Parse + Scope     │  2. send │ SensorManager                    │
│   │  drop out-of-scope   │ ───────► │  POST /api/sensors/ingest        │
│   ▼                      │          │   │ token auth + scope re-check  │
│ disk spool (bounded)     │          │   ▼                              │
│ store-and-forward        │          │ NetworkEngine per sensor         │
└──────────────────────────┘          │   └─ same protocol decoders      │
                                       │ /api/sensors/{id}/packets|frames │
                                       │ /api/sensors/{id}/quic           │
                                       └──────────────────────────────────┘
```

## Pairing

1. The operator (normal API authentication) creates an enrollment with a name
   and the engagement scope:

   ```bash
   curl -X POST http://127.0.0.1:8000/api/sensors/enrollments \
     -H "X-API-Key: $NYX_API_KEY" \
     -H "Content-Type: application/json" \
     -d '{"name":"edge-pi","scope_cidrs":["10.0.0.0/24"],"ports":[53,443]}'
   ```

   The response contains a one-time `code`, valid for 10 minutes and bound to
   the requested scope. `scope_cidrs` must contain at least one CIDR; a `/0`
   network is rejected. Each sensor record stores only a SHA-256 hash of its
   token; the plaintext token is returned once.

2. The sensor exchanges the code for a per-sensor token:

   ```bash
   nyx-sensor -controller http://192.168.1.10:8000 -code '<PAIRING_CODE>' \
     -state /etc/nyx/sensor-state.json -spool /var/lib/nyx-sensor/spool \
     -iface eth0
   ```

   Pairing responses include the sensor id, token and the scope. The agent
   saves them in a private state file (`0600`) and reuses the token on restart;
   `-force-pair` with a new code re-enrolls the sensor.

### API surface

| Method | Path | Authentication | Purpose |
|---|---|---|---|
| `POST` | `/api/sensors/enrollments` | operator API key / session | Create a one-time pairing code and scope |
| `GET` | `/api/sensors` | operator API key / session | Sensors, online state and forwarding counters |
| `DELETE` | `/api/sensors/{sensor_id}` | operator API key / session | Revoke the token and drop its in-memory engine |
| `GET` | `/api/sensors/{sensor_id}/packets` | operator API key / session | Recent packet summaries (`limit` 1–1000) |
| `GET` | `/api/sensors/{sensor_id}/frames` | operator API key / session | Decoded protocol frames (`limit` 1–1000) |
| `GET` | `/api/sensors/{sensor_id}/quic` | operator API key / session | Aggregated QUIC connections |
| `POST` | `/api/sensors/pair` | one-time pairing code | Exchange the code for a sensor token |
| `POST` | `/api/sensors/ingest` | `X-Sensor-Token` header | Forward a batch of raw frames |

`/api/sensors/pair` and `/api/sensors/ingest` are the only routes exempt from
the operator API key: a remote sensor cannot hold it. They authenticate
themselves (single-use code, per-sensor token), and every failure returns
`401`. Everything else keeps the normal API-key/session validation.

## Controller UI

The **Sensors** page (`/sensors`, sidebar group **TRAFFIC**) exposes the
controller API from the desktop UI:

- **Pair a sensor:** enter a name, scope CIDRs (one per line or comma
  separated) and optional ports to create a one-time pairing code. The page
  shows the code, its expiry, the bound scope and the `nyx-sensor` command.
- **Paired sensors:** online/offline state, scope and ports, packet
  accepted/received/dropped counters, buffered packets/frames, QUIC connection
  count and last-seen time. The list refreshes every 5 seconds while the page
  is visible; **Refresh sensors** reloads it immediately.
- **Inspect:** per-sensor tabs for **Packets**, **Frames**, **QUIC** and
  **SMB**, using `GET /api/sensors/{sensor_id}/packets`, `/frames`, `/quic` and
  `/smb`.
- **Revoke:** an inline two-step confirmation calls
  `DELETE /api/sensors/{sensor_id}` and removes the sensor from the list.

The page shows a passive-only notice: no active probes or scans run from the
UI or the agent. Component coverage lives in
`frontend/src/components/__tests__/Sensors.test.tsx`.

## Scope and RoE enforcement

The same rule runs in the agent **before** a packet enters the batch/spool and
again in the controller **before** decoding (defence in depth):

- at least one endpoint IP (source or destination) must be inside one of the
  `scope_cidrs` networks;
- when `ports` is not empty, at least one endpoint port must be in the list
  (non-TCP/UDP frames have port 0, so they are dropped when a port filter is
  configured);
- IPv4, IPv6 and VLAN-tagged Ethernet frames are parsed; frames with malformed
  headers or unsupported link types are dropped and counted.

Out-of-scope frames are never queued on disk and never sent. The controller
reports them as `dropped_out_of_scope` if a misbehaving sensor sends them
anyway, and malformed/oversized frames as `dropped_invalid`.

## Wire format

`POST /api/sensors/ingest` (JSON, max 512 packets and ~2 MiB decoded per batch):

```json
{
  "agent_version": "0.1.0",
  "packets": [
    {
      "timestamp": "2026-12-16T12:00:00.123456Z",
      "data": "<base64 raw frame>",
      "linktype": 1
    }
  ]
}
```

- `data` is the raw Ethernet frame (`linktype: 1`) or bare IPv4/IPv6 datagram
  (`linktype: 101`), capped at 262,144 bytes per packet (libpcap `MAXIMUM_SNAPLEN`).
- `timestamp` is RFC 3339 (the controller also accepts epoch seconds).
- Response: `{"sensor_id", "accepted", "dropped_out_of_scope", "dropped_invalid", "packets_received"}`.

Each sensor engine keeps bounded packet/frame buffers and the same idle/hard
limits as the local engine. Sensor frames are **not** pushed to the live
Network WebSocket feed.

## Agent

`sensor/` is a standalone Go module with no third-party dependencies.

```bash
cd sensor
go build -o nyx-sensor .
```

| Flag | Meaning |
|---|---|
| `-controller` | Controller base URL (`http://host:8000`) |
| `-code` | One-time pairing code (required only for the first run) |
| `-state` | Pairing state file (default `nyx-sensor-state.json`, mode `0600`) |
| `-spool` | Store-and-forward directory (default `nyx-sensor-spool`) |
| `-iface` | Live capture interface (Linux `AF_PACKET`, needs `CAP_NET_RAW`/root) |
| `-pcap` | Replay a classic PCAP file (Ethernet or raw IP, micro/nano, both byte orders) |
| `-batch` | Packets per batch (default 64, max 512) |
| `-flush-interval` | Maximum wait before sending a partial batch (default 5s) |
| `-timeout` | Controller HTTP timeout (default 10s) |
| `-force-pair` | Ignore the existing state file and pair again with `-code` |
| `-version` | Print the agent version |

Store-and-forward: when the controller is unreachable, returns `429`, or
returns `5xx`, the batch is written atomically to the spool directory (private
files `0600`, at most 512 batches; the oldest is dropped when full) and sent in
order when the controller returns. A permanent rejection (`401`/`403`/other
`4xx`) is returned as an error and the batch is not queued forever. New
batches queue behind pending spool files so packet order is preserved across
outages and restarts.

```bash
# Offline replay (any OS)
nyx-sensor -controller http://127.0.0.1:8000 -code '<CODE>' \
  -state /tmp/sensor-state.json -spool /tmp/sensor-spool \
  -pcap capture.pcap

# Live capture on a Raspberry Pi / Linux host
sudo setcap cap_net_raw+ep ./nyx-sensor
./nyx-sensor -controller http://192.168.1.10:8000 -code '<CODE>' -iface eth0
```

## Tests

- `sensor/internal/packet/*_test.go` — Ethernet/VLAN/IPv4/IPv6 parsing,
  malformed frames, PCAP micro/nano in both byte orders, truncated captures.
- `sensor/internal/scope/scope_test.go` — CIDR/IPv6/host-bit/port matching and
  rejection of `/0` and invalid entries.
- `sensor/internal/agent/agent_test.go` — pairing HTTP exchange, scope
  filtering before send, batch splitting and order, store-and-forward across a
  simulated restart and recovery, permanent rejection, bounded/corrupt spool,
  private state file.
- `backend/tests/test_sensor_api.py` — real FastAPI routes + `SensorRegistry`
  + `NetworkEngine` pipeline: auth boundaries, one-time pairing, persistence,
  scope/port filtering, VLAN/IPv6/raw-IP parsing, DNS frames decoded from
  sensor packets, revocation, batch/query limits.
- `backend/tests/test_sensor_e2e.py` — real Go binary against a real uvicorn
  controller: pairing, PCAP replay with one in-scope and one out-of-scope DNS
  query, filtering, decoded frames, persisted-token reuse.
- `frontend/src/components/__tests__/Sensors.test.tsx` — Sensors page: pairing
  form and validation, paired sensor list, packet/frame/QUIC/SMB detail tabs
  and two-step revoke.
- CI: the `Nyx Sensor (Go + Python E2E)` job runs `go test ./...`,
  `go vet ./...`, `gofmt` check and the end-to-end test.

## Limits

- Passive only: no active probe / scan command yet; the agent and the Sensors
  page capture, forward and inspect frames without sending traffic.
- Live capture is Linux-only in this build (`AF_PACKET`); PCAP replay works on
  Windows/macOS/Linux. Windows/macOS live capture would need Npcap or a pcap
  library.
- Pairing/ingest use a bearer token over HTTP (no mTLS). Put the controller on
  a trusted network, VPN or HTTPS reverse proxy and revoke unused sensors.
- Sensor runtime counters (`packets_received`, spool state) are in memory on
  the controller; paired sensor records and token hashes persist at
  `NYX_HOME/sensors.json` (or backend/data in dev).
- The sensor's own scope copy comes from the pairing response; the controller
  remains the source of truth and re-checks every packet.
