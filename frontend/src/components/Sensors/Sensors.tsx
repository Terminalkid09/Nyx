import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { AlertTriangle, Copy, RadioTower, RefreshCw, ShieldAlert, Trash2, X } from 'lucide-react'
import {
  createSensorEnrollment,
  fetchSensorFrames,
  fetchSensorPackets,
  fetchSensorQuic,
  fetchSensorSmb,
  listSensors,
  revokeSensor,
  type SensorEnrollment,
  type SensorFrame,
  type SensorPacket,
  type SensorQuicConnection,
  type SensorSmbConnection,
  type SensorSummary,
} from '../../api/endpoints/sensors'

type SensorTab = 'packets' | 'frames' | 'quic' | 'smb'

const TABS: { key: SensorTab; label: string }[] = [
  { key: 'packets', label: 'Packets' },
  { key: 'frames', label: 'Frames' },
  { key: 'quic', label: 'QUIC' },
  { key: 'smb', label: 'SMB' },
]

function splitValues(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean)
}

function parsePorts(value: string): number[] {
  const entries = splitValues(value)
  const ports: number[] = []
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) throw new Error(`Invalid port: ${entry}`)
    const port = Number(entry)
    if (port < 1 || port > 65535) throw new Error(`Port out of range: ${entry}`)
    ports.push(port)
  }
  return ports
}

function errorDetail(error: unknown, fallback: string): string {
  const typed = error as { response?: { data?: { detail?: unknown } }; message?: string }
  const detail = typed.response?.data?.detail
  if (typeof detail === 'string' && detail) return detail
  return typed.message || fallback
}

function formatTime(value: string | null | undefined): string {
  if (!value) return 'Never'
  const parsed = new Date(value)
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString()
}

function frameSummary(frame: SensorFrame): string {
  try {
    const text = JSON.stringify(frame.data)
    return text.length > 220 ? `${text.slice(0, 217)}…` : text
  } catch {
    return '—'
  }
}

function endpoint(host?: string, port?: number): string {
  if (!host) return '—'
  return port != null ? `${host}:${port}` : host
}

export function Sensors() {
  const [sensors, setSensors] = useState<SensorSummary[]>([])
  const [loading, setLoading] = useState(true)
  const [pageError, setPageError] = useState('')
  const [enrollment, setEnrollment] = useState<SensorEnrollment | null>(null)
  const [name, setName] = useState('')
  const [scopeText, setScopeText] = useState('')
  const [portsText, setPortsText] = useState('')
  const [creating, setCreating] = useState(false)
  const [formError, setFormError] = useState('')
  const [copied, setCopied] = useState(false)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [tab, setTab] = useState<SensorTab>('packets')
  const [detailLoading, setDetailLoading] = useState(false)
  const [detailError, setDetailError] = useState('')
  const [packets, setPackets] = useState<SensorPacket[]>([])
  const [frames, setFrames] = useState<SensorFrame[]>([])
  const [quic, setQuic] = useState<SensorQuicConnection[]>([])
  const [smb, setSmb] = useState<SensorSmbConnection[]>([])
  const [pendingRevoke, setPendingRevoke] = useState<string | null>(null)
  const [busyRevoke, setBusyRevoke] = useState<string | null>(null)

  const loadSensors = useCallback(async () => {
    try {
      setSensors(await listSensors())
      setPageError('')
    } catch (error) {
      setPageError(errorDetail(error, 'Could not load sensors'))
    } finally {
      setLoading(false)
    }
  }, [])

  const loadDetail = useCallback(async (sensorId: string, activeTab: SensorTab) => {
    setDetailLoading(true)
    setDetailError('')
    try {
      if (activeTab === 'packets') {
        setPackets(await fetchSensorPackets(sensorId, 200))
      } else if (activeTab === 'frames') {
        setFrames(await fetchSensorFrames(sensorId, 200))
      } else if (activeTab === 'quic') {
        setQuic(await fetchSensorQuic(sensorId))
      } else {
        setSmb(await fetchSensorSmb(sensorId))
      }
    } catch (error) {
      setDetailError(errorDetail(error, 'Could not load sensor traffic'))
    } finally {
      setDetailLoading(false)
    }
  }, [])

  useEffect(() => {
    let cancelled = false
    listSensors()
      .then((list) => {
        if (cancelled) return
        setSensors(list)
        setPageError('')
      })
      .catch((error: unknown) => {
        if (!cancelled) setPageError(errorDetail(error, 'Could not load sensors'))
      })
      .finally(() => {
        if (!cancelled) setLoading(false)
      })
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (typeof document === 'undefined' || !document.hidden) {
        void loadSensors()
      }
    }, 5000)
    return () => window.clearInterval(timer)
  }, [loadSensors])

  const openSensor = (sensorId: string) => {
    setSelectedId(sensorId)
    setTab('packets')
    setPackets([])
    setFrames([])
    setQuic([])
    setSmb([])
    setPendingRevoke(null)
    void loadDetail(sensorId, 'packets')
  }

  const changeTab = (next: SensorTab) => {
    setTab(next)
    if (selectedId) void loadDetail(selectedId, next)
  }

  const handleEnroll = async (event: FormEvent) => {
    event.preventDefault()
    setFormError('')
    setEnrollment(null)
    setCopied(false)
    const trimmedName = name.trim()
    if (!trimmedName) {
      setFormError('Sensor name is required')
      return
    }
    const cidrs = splitValues(scopeText)
    if (cidrs.length === 0) {
      setFormError('Enter at least one scope CIDR')
      return
    }
    let ports: number[]
    try {
      ports = parsePorts(portsText)
    } catch (error) {
      setFormError(error instanceof Error ? error.message : 'Invalid port list')
      return
    }
    setCreating(true)
    try {
      const created = await createSensorEnrollment({
        name: trimmedName,
        scope_cidrs: cidrs,
        ports,
      })
      setEnrollment(created)
      setName('')
      setScopeText('')
      setPortsText('')
    } catch (error) {
      setFormError(errorDetail(error, 'Could not create pairing code'))
    } finally {
      setCreating(false)
    }
  }

  const copyPairingCode = async () => {
    if (!enrollment) return
    try {
      await navigator.clipboard.writeText(enrollment.code)
      setCopied(true)
    } catch {
      setCopied(false)
    }
  }

  const handleRevoke = async (sensorId: string) => {
    setBusyRevoke(sensorId)
    setPageError('')
    try {
      await revokeSensor(sensorId)
      if (selectedId === sensorId) {
        setSelectedId(null)
        setPackets([])
        setFrames([])
        setQuic([])
        setSmb([])
        setDetailError('')
      }
      setPendingRevoke(null)
      await loadSensors()
    } catch (error) {
      setPageError(errorDetail(error, 'Could not revoke sensor'))
    } finally {
      setBusyRevoke(null)
    }
  }

  const selectedSensor = sensors.find((sensor) => sensor.sensor_id === selectedId) ?? null
  const pairingOrigin =
    typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:8000'
  const pairingCommand = enrollment
    ? `nyx-sensor -controller ${pairingOrigin} -code '${enrollment.code}' -iface eth0`
    : ''

  return (
    <div className="flex h-full flex-col overflow-y-auto bg-gray-950 p-4 text-gray-200">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold text-white">
            <RadioTower size={18} className="text-purple-400" aria-hidden="true" />
            Sensors
          </h1>
          <p className="mt-1 text-xs text-gray-500">
            Pair Nyx Sensor agents on other hosts or segments and inspect the traffic they forward to the
            controller. Frames use the same protocol decoders as local capture and PCAP import.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadSensors()}
          className="flex items-center gap-1.5 rounded border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800"
        >
          <RefreshCw size={13} aria-hidden="true" />
          Refresh sensors
        </button>
      </div>

      {pageError && (
        <div role="alert" className="mb-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
          {pageError}
        </div>
      )}

      <div className="mb-4 flex items-start gap-2 rounded border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-xs text-amber-200/90">
        <ShieldAlert size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
        <span>
          Passive capture only: the agent forwards raw frames and the controller re-checks the sensor scope
          before decoding. No active probes or scans run from this page.
        </span>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <section
          className="rounded-lg border border-gray-800 bg-gray-900/50 p-4 xl:col-span-1"
          aria-labelledby="sensor-enroll-heading"
        >
          <div className="mb-3 flex items-center gap-2">
            <RadioTower size={16} className="text-purple-400" aria-hidden="true" />
            <h2 id="sensor-enroll-heading" className="text-sm font-semibold text-gray-200">
              Pair a sensor
            </h2>
          </div>
          <p className="mb-3 text-[11px] text-gray-500">
            Create a one-time pairing code bound to the scope below. The code is valid for 10 minutes
            and can be exchanged once by the agent.
          </p>
          <form onSubmit={handleEnroll} className="space-y-3">
            <label className="block text-xs text-gray-400">
              Sensor name
              <input
                aria-label="Sensor name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="edge-pi"
                maxLength={64}
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
              />
            </label>
            <label className="block text-xs text-gray-400">
              Scope CIDRs (one per line or comma separated)
              <textarea
                aria-label="Scope CIDRs"
                value={scopeText}
                onChange={(event) => setScopeText(event.target.value)}
                placeholder="10.0.0.0/24"
                rows={2}
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 font-mono text-xs text-gray-200"
              />
            </label>
            <label className="block text-xs text-gray-400">
              Ports (optional)
              <input
                aria-label="Ports (optional)"
                value={portsText}
                onChange={(event) => setPortsText(event.target.value)}
                placeholder="53, 443"
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
              />
            </label>
            <button
              type="submit"
              disabled={creating}
              className="flex items-center gap-1.5 rounded bg-purple-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {creating ? 'Creating…' : 'Create pairing code'}
            </button>
          </form>
          {formError && (
            <p role="alert" className="mt-3 text-xs text-red-400">
              {formError}
            </p>
          )}
          {enrollment && (
            <div
              data-testid="sensor-enrollment"
              className="mt-4 rounded border border-gray-800 bg-gray-950/70 p-3 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-gray-400">Pairing code</span>
                <span className="text-gray-500">{enrollment.name}</span>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-2">
                <code
                  data-testid="sensor-pairing-code"
                  className="rounded bg-gray-900 px-2 py-1 font-mono text-sm text-purple-300"
                >
                  {enrollment.code}
                </code>
                <button
                  type="button"
                  onClick={() => void copyPairingCode()}
                  className="flex items-center gap-1 rounded border border-gray-700 px-2 py-1 text-[11px] text-gray-300 hover:bg-gray-800"
                >
                  <Copy size={11} aria-hidden="true" />
                  {copied ? 'Copied' : 'Copy code'}
                </button>
              </div>
              <div className="mt-2 text-[11px] text-gray-500">
                Scope: {enrollment.scope_cidrs.join(', ')}
                {enrollment.ports.length > 0 ? ` · ports ${enrollment.ports.join(', ')}` : ' · any port'}
                {' · '}expires {formatTime(enrollment.expires_at)}
              </div>
              <pre className="mt-2 overflow-auto rounded border border-gray-800 bg-black/50 p-2 font-mono text-[10px] text-gray-300">
                {pairingCommand}
              </pre>
            </div>
          )}
        </section>

        <section
          className="rounded-lg border border-gray-800 bg-gray-900/50 p-4 xl:col-span-2"
          aria-labelledby="sensor-list-heading"
        >
          <div className="mb-3 flex items-center justify-between gap-2">
            <h2 id="sensor-list-heading" className="text-sm font-semibold text-gray-200">
              Paired sensors
            </h2>
            <span className="text-[11px] text-gray-500">{sensors.length} paired</span>
          </div>
          {loading ? (
            <p className="text-xs text-gray-500">Loading sensors…</p>
          ) : sensors.length === 0 ? (
            <p className="text-xs text-gray-500">
              No sensors paired yet. Create a pairing code and run the Nyx Sensor agent with it.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-gray-800 text-left text-[10px] uppercase tracking-wider text-gray-500">
                    <th className="px-2 py-2">Sensor</th>
                    <th className="px-2 py-2">Status</th>
                    <th className="px-2 py-2">Scope</th>
                    <th className="px-2 py-2">Packets</th>
                    <th className="px-2 py-2">Buffered</th>
                    <th className="px-2 py-2">Last seen</th>
                    <th className="px-2 py-2">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {sensors.map((sensor) => (
                    <tr key={sensor.sensor_id} className="border-b border-gray-800/60 last:border-0">
                      <td className="px-2 py-2 align-top">
                        <div className="font-medium text-gray-200">{sensor.name}</div>
                        <div className="font-mono text-[10px] text-gray-500">{sensor.sensor_id}</div>
                        <div className="text-[10px] text-gray-600">
                          {sensor.agent_version ? `agent ${sensor.agent_version}` : 'agent version unknown'}
                        </div>
                      </td>
                      <td className="px-2 py-2 align-top">
                        <span
                          data-testid={`sensor-status-${sensor.sensor_id}`}
                          className={
                            sensor.online
                              ? 'rounded bg-green-500/15 px-2 py-0.5 font-medium text-green-300'
                              : 'rounded bg-gray-700/60 px-2 py-0.5 font-medium text-gray-300'
                          }
                        >
                          {sensor.online ? 'Online' : 'Offline'}
                        </span>
                      </td>
                      <td className="px-2 py-2 align-top font-mono text-[11px] text-gray-300">
                        <div>{sensor.scope_cidrs.join(', ')}</div>
                        <div className="text-gray-500">
                          {sensor.ports.length > 0 ? `ports ${sensor.ports.join(', ')}` : 'any port'}
                        </div>
                      </td>
                      <td className="px-2 py-2 align-top text-gray-300">
                        <div>{sensor.packets_accepted} accepted</div>
                        <div className="text-[11px] text-gray-500">
                          {sensor.packets_received} received ·{' '}
                          {sensor.packets_dropped_out_of_scope + sensor.packets_dropped_invalid} dropped
                        </div>
                      </td>
                      <td className="px-2 py-2 align-top text-gray-300">
                        <div>
                          {sensor.packets_buffered} pkts · {sensor.frames_buffered} frames
                        </div>
                        {sensor.quic_connections > 0 && (
                          <div className="text-[11px] text-gray-500">
                            {sensor.quic_connections} QUIC conn(s)
                          </div>
                        )}
                      </td>
                      <td className="px-2 py-2 align-top text-[11px] text-gray-400">
                        {formatTime(sensor.last_seen)}
                      </td>
                      <td className="px-2 py-2 align-top">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <button
                            type="button"
                            aria-label={`Inspect ${sensor.name}`}
                            onClick={() => openSensor(sensor.sensor_id)}
                            className="rounded border border-gray-700 px-2 py-1 text-[11px] text-gray-300 hover:bg-gray-800"
                          >
                            Inspect
                          </button>
                          {pendingRevoke === sensor.sensor_id ? (
                            <>
                              <button
                                type="button"
                                onClick={() => void handleRevoke(sensor.sensor_id)}
                                disabled={busyRevoke === sensor.sensor_id}
                                className="rounded bg-red-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-red-500 disabled:opacity-50"
                              >
                                {busyRevoke === sensor.sensor_id ? 'Revoking…' : 'Confirm revoke'}
                              </button>
                              <button
                                type="button"
                                onClick={() => setPendingRevoke(null)}
                                disabled={busyRevoke === sensor.sensor_id}
                                className="rounded border border-gray-700 px-2 py-1 text-[11px] text-gray-300 hover:bg-gray-800 disabled:opacity-50"
                              >
                                Cancel
                              </button>
                            </>
                          ) : (
                            <button
                              type="button"
                              aria-label={`Revoke ${sensor.name}`}
                              onClick={() => setPendingRevoke(sensor.sensor_id)}
                              className="flex items-center gap-1 rounded border border-red-900/50 px-2 py-1 text-[11px] text-red-300 hover:bg-red-950/40"
                            >
                              <Trash2 size={11} aria-hidden="true" />
                              Revoke
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {selectedId && (
        <section
          className="mt-4 rounded-lg border border-gray-800 bg-gray-900/50 p-4"
          aria-labelledby="sensor-detail-heading"
        >
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <AlertTriangle size={16} className="text-purple-400" aria-hidden="true" />
              <h2 id="sensor-detail-heading" className="text-sm font-semibold text-gray-200">
                Sensor traffic · {selectedSensor?.name ?? selectedId}
              </h2>
              <span className="font-mono text-[10px] text-gray-500">{selectedId}</span>
            </div>
            <button
              type="button"
              aria-label="Close sensor detail"
              onClick={() => {
                setSelectedId(null)
                setDetailError('')
              }}
              className="flex items-center gap-1 rounded border border-gray-700 px-2 py-1 text-[11px] text-gray-300 hover:bg-gray-800"
            >
              <X size={11} aria-hidden="true" />
              Close
            </button>
          </div>

          <div role="tablist" aria-label="Sensor traffic" className="mb-3 flex flex-wrap gap-1.5">
            {TABS.map((item) => (
              <button
                key={item.key}
                type="button"
                role="tab"
                aria-selected={tab === item.key}
                onClick={() => changeTab(item.key)}
                className={
                  tab === item.key
                    ? 'rounded bg-purple-600 px-3 py-1.5 text-xs font-medium text-white'
                    : 'rounded border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800'
                }
              >
                {item.label}
              </button>
            ))}
          </div>

          {detailError && (
            <p role="alert" className="mb-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
              {detailError}
            </p>
          )}

          {detailLoading ? (
            <p className="text-xs text-gray-500">Loading sensor traffic…</p>
          ) : tab === 'packets' ? (
            packets.length === 0 ? (
              <p className="text-xs text-gray-500">No packets buffered for this sensor.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-gray-800 text-left text-[10px] uppercase tracking-wider text-gray-500">
                      <th className="px-2 py-2">Time</th>
                      <th className="px-2 py-2">Proto</th>
                      <th className="px-2 py-2">Source</th>
                      <th className="px-2 py-2">Destination</th>
                      <th className="px-2 py-2">Length</th>
                    </tr>
                  </thead>
                  <tbody>
                    {packets.map((packet, index) => (
                      <tr key={`${packet.timestamp}-${index}`} className="border-b border-gray-800/60 last:border-0">
                        <td className="px-2 py-1.5 text-[11px] text-gray-400">{formatTime(packet.timestamp)}</td>
                        <td className="px-2 py-1.5 font-mono text-gray-300">
                          {packet.proto ?? '—'}
                          {packet.service ? ` · ${packet.service}` : ''}
                        </td>
                        <td className="px-2 py-1.5 font-mono text-gray-300">
                          {endpoint(packet.src, packet.sport)}
                        </td>
                        <td className="px-2 py-1.5 font-mono text-gray-300">
                          {endpoint(packet.dst, packet.dport)}
                        </td>
                        <td className="px-2 py-1.5 text-gray-400">{packet.length ?? '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : tab === 'frames' ? (
            frames.length === 0 ? (
              <p className="text-xs text-gray-500">No decoded frames for this sensor.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-gray-800 text-left text-[10px] uppercase tracking-wider text-gray-500">
                      <th className="px-2 py-2">Time</th>
                      <th className="px-2 py-2">Type</th>
                      <th className="px-2 py-2">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {frames.map((frame, index) => (
                      <tr key={`${frame.timestamp}-${frame.frame_type}-${index}`} className="border-b border-gray-800/60 last:border-0">
                        <td className="px-2 py-1.5 text-[11px] text-gray-400">{formatTime(frame.timestamp)}</td>
                        <td className="px-2 py-1.5 font-mono text-purple-300">{frame.frame_type}</td>
                        <td
                          className="max-w-[36rem] truncate px-2 py-1.5 font-mono text-[11px] text-gray-400"
                          title={frameSummary(frame)}
                        >
                          {frameSummary(frame)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : tab === 'quic' ? (
            quic.length === 0 ? (
              <p className="text-xs text-gray-500">No QUIC connections for this sensor.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-gray-800 text-left text-[10px] uppercase tracking-wider text-gray-500">
                      <th className="px-2 py-2">Connection</th>
                      <th className="px-2 py-2">Version</th>
                      <th className="px-2 py-2">SNI</th>
                      <th className="px-2 py-2">ALPN</th>
                      <th className="px-2 py-2">HTTP/3</th>
                      <th className="px-2 py-2">Packets</th>
                      <th className="px-2 py-2">Initial</th>
                    </tr>
                  </thead>
                  <tbody>
                    {quic.map((conn) => (
                      <tr key={conn.conn_id} className="border-b border-gray-800/60 last:border-0">
                        <td className="px-2 py-1.5 font-mono text-[11px] text-gray-300">{conn.conn_id}</td>
                        <td className="px-2 py-1.5 text-gray-300">{conn.version_name ?? '—'}</td>
                        <td className="px-2 py-1.5 font-mono text-gray-300">{conn.sni || '—'}</td>
                        <td className="px-2 py-1.5 font-mono text-[11px] text-gray-400">
                          {(conn.alpn ?? []).join(', ') || '—'}
                        </td>
                        <td className="px-2 py-1.5">
                          {conn.http3 ? (
                            <span className="rounded bg-orange-500/15 px-1.5 py-0.5 text-[10px] text-orange-300">
                              HTTP/3
                            </span>
                          ) : (
                            <span className="text-gray-600">—</span>
                          )}
                        </td>
                        <td className="px-2 py-1.5 text-gray-300">{conn.packet_count ?? 0}</td>
                        <td className="px-2 py-1.5 text-gray-400">
                          {conn.initial_decrypted ? 'decrypted' : 'header only'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          ) : smb.length === 0 ? (
            <p className="text-xs text-gray-500">No SMB connections for this sensor.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-gray-800 text-left text-[10px] uppercase tracking-wider text-gray-500">
                    <th className="px-2 py-2">Connection</th>
                    <th className="px-2 py-2">Version</th>
                    <th className="px-2 py-2">Dialect</th>
                    <th className="px-2 py-2">User</th>
                    <th className="px-2 py-2">Domain</th>
                    <th className="px-2 py-2">Shares</th>
                    <th className="px-2 py-2">Messages</th>
                  </tr>
                </thead>
                <tbody>
                  {smb.map((conn) => (
                    <tr key={conn.conn_id} className="border-b border-gray-800/60 last:border-0">
                      <td className="px-2 py-1.5 font-mono text-[11px] text-gray-300">{conn.conn_id}</td>
                      <td className="px-2 py-1.5 text-gray-300">{conn.version ?? '—'}</td>
                      <td className="px-2 py-1.5 text-gray-300">{conn.dialect ?? '—'}</td>
                      <td className="px-2 py-1.5 text-gray-300">{conn.username || '—'}</td>
                      <td className="px-2 py-1.5 text-gray-300">{conn.domain || '—'}</td>
                      <td className="px-2 py-1.5 text-gray-300">{(conn.shares ?? []).join(', ') || '—'}</td>
                      <td className="px-2 py-1.5 text-gray-300">{conn.message_count ?? 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  )
}

export default Sensors
