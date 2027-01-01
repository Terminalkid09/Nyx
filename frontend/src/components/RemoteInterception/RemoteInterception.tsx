import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  Eye,
  EyeOff,
  Play,
  RefreshCw,
  ShieldAlert,
  Square,
  Wifi,
} from 'lucide-react'
import { useSessionStore } from '../../store/useSessionStore'
import {
  confirmRemoteRollback,
  errorDetail,
  getRemotePeerConfig,
  getRemoteStatus,
  listNetworkRoe,
  listRemoteProviders,
  listRemoteSessions,
  listRouters,
  listScopeRules,
  startRemoteInterception,
  stopRemoteInterception,
  type NetworkRoEProfile,
  type NetworkScopeRule,
  type RemoteProviderEntry,
  type RemoteSessionItem,
  type RemoteStatus,
  type RouterProfile,
} from '../../api/endpoints/remoteInterception'
import { NetworkPolicySection } from './NetworkPolicySection'
import { RouterProfilesSection } from './RouterProfilesSection'

function splitValues(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean)
}

function parsePorts(value: string): number[] | null {
  const entries = splitValues(value)
  if (entries.length === 0) return null
  const ports: number[] = []
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) throw new Error(`Invalid port: ${entry}`)
    const port = Number(entry)
    if (port < 1 || port > 65535) throw new Error(`Port out of range: ${entry}`)
    ports.push(port)
  }
  return ports
}

const PROTOCOLS = ['tcp', 'udp', 'icmp']

export function RemoteInterception() {
  const activeSessionId = useSessionStore((state) => state.activeSessionId)
  const fetchSessions = useSessionStore((state) => state.fetchSessions)

  const [providers, setProviders] = useState<RemoteProviderEntry[]>([])
  const [providerId, setProviderId] = useState('wireguard')
  const [status, setStatus] = useState<RemoteStatus | null>(null)
  const [sessions, setSessions] = useState<RemoteSessionItem[]>([])
  const [roeProfiles, setRoeProfiles] = useState<NetworkRoEProfile[]>([])
  const [scopeRules, setScopeRules] = useState<NetworkScopeRule[]>([])
  const [routers, setRouters] = useState<RouterProfile[]>([])
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [pageError, setPageError] = useState('')
  const [feedback, setFeedback] = useState('')

  const [roeProfileId, setRoeProfileId] = useState('')
  const [targetsText, setTargetsText] = useState('')
  const [portsText, setPortsText] = useState('')
  const [selectedProtocols, setSelectedProtocols] = useState<string[]>([])
  const [peerCount, setPeerCount] = useState('1')
  const [wgInterface, setWgInterface] = useState('wg0')
  const [wgListenPort, setWgListenPort] = useState('51820')
  const [wgProxyPort, setWgProxyPort] = useState('8082')
  const [wgPeerEndpoint, setWgPeerEndpoint] = useState('')
  const [routerRef, setRouterRef] = useState('')
  const [mode, setMode] = useState<'redirect' | 'span' | 'both'>('redirect')
  const [lanInterface, setLanInterface] = useState('br-lan')
  const [nyxEndpoint, setNyxEndpoint] = useState('')
  const [redirectPort, setRedirectPort] = useState('8082')
  const [spanTarget, setSpanTarget] = useState('')
  const [formError, setFormError] = useState('')
  const [peerConfig, setPeerConfig] = useState('')
  const [showPeerConfig, setShowPeerConfig] = useState(false)

  const selectedProvider = useMemo(
    () => providers.find((entry) => entry.provider_id === providerId) ?? null,
    [providers, providerId],
  )
  const providerSupported = selectedProvider?.capabilities?.supported !== false
  const unsupportedReason =
    selectedProvider?.capabilities?.reason?.toString() || 'not available on this host'
  const reloadAll = useCallback(async () => {
    try {
      await fetchSessions().catch(() => undefined)
      const [providerList, providerStatus, sessionList, roeList, scopeList, routerList] =
        await Promise.all([
          listRemoteProviders(),
          getRemoteStatus(providerId, activeSessionId),
          listRemoteSessions(activeSessionId),
          listNetworkRoe(),
          listScopeRules(activeSessionId),
          listRouters(),
        ])
      setProviders(providerList)
      setStatus(providerStatus)
      setSessions(sessionList)
      setRoeProfiles(roeList)
      setScopeRules(scopeList)
      setRouters(routerList)
      setPageError('')
      setRouterRef((current) => {
        if (current && routerList.some((router) => router.name === current)) return current
        return routerList[0]?.name ?? ''
      })
      setRoeProfileId((current) => {
        const active = roeList.filter((profile) => profile.active && profile.signature_valid)
        if (current && active.some((profile) => profile.id === current)) return current
        return active[0]?.id ?? ''
      })
    } catch (error: any) {
      setPageError(errorDetail(error, 'Could not load remote interception state'))
    } finally {
      setLoading(false)
    }
  }, [activeSessionId, fetchSessions, providerId])

  const pollStatus = useCallback(async () => {
    if (typeof document !== 'undefined' && document.hidden) return
    try {
      const [providerList, providerStatus, sessionList] = await Promise.all([
        listRemoteProviders(),
        getRemoteStatus(providerId, activeSessionId),
        listRemoteSessions(activeSessionId),
      ])
      setProviders(providerList)
      setStatus(providerStatus)
      setSessions(sessionList)
    } catch {
      // Transient poll failures keep the last known fail-closed state visible.
    }
  }, [activeSessionId, providerId])

  useEffect(() => {
    void reloadAll()
  }, [reloadAll])

  useEffect(() => {
    const timer = window.setInterval(() => {
      void pollStatus()
    }, 5000)
    return () => window.clearInterval(timer)
  }, [pollStatus])

  const buildOptions = (): Record<string, unknown> => {
    if (providerId === 'openwrt') {
      const options: Record<string, unknown> = {
        router_ref: routerRef.trim(),
        mode,
        lan_interface: lanInterface.trim(),
      }
      if (mode === 'redirect' || mode === 'both') {
        if (!nyxEndpoint.trim()) throw new Error('Nyx endpoint is required for redirect mode')
        options.nyx_endpoint = nyxEndpoint.trim()
        if (!redirectPort.trim()) throw new Error('Redirect port is required for redirect mode')
        const parsedRedirectPort = Number(redirectPort)
        if (!Number.isInteger(parsedRedirectPort) || parsedRedirectPort < 1 || parsedRedirectPort > 65535) {
          throw new Error('Redirect port must be between 1 and 65535')
        }
        options.redirect_port = parsedRedirectPort
      }
      if (mode === 'span' || mode === 'both') {
        if (!spanTarget.trim()) throw new Error('SPAN destination interface is required for SPAN mode')
        options.span_target = spanTarget.trim()
      }
      return options
    }
    const options: Record<string, unknown> = {}
    if (wgInterface.trim()) options.interface = wgInterface.trim()
    if (wgListenPort.trim()) {
      const parsedListenPort = Number(wgListenPort)
      if (!Number.isInteger(parsedListenPort) || parsedListenPort < 1 || parsedListenPort > 65535) {
        throw new Error('WireGuard listen port must be between 1 and 65535')
      }
      options.listen_port = parsedListenPort
    }
    if (wgProxyPort.trim()) {
      const parsedProxyPort = Number(wgProxyPort)
      if (!Number.isInteger(parsedProxyPort) || parsedProxyPort < 1 || parsedProxyPort > 65535) {
        throw new Error('Proxy port must be between 1 and 65535')
      }
      options.transparent_proxy_port = parsedProxyPort
    }
    if (wgPeerEndpoint.trim()) options.peer_endpoint = wgPeerEndpoint.trim()
    return options
  }

  const handleStart = async (event: React.FormEvent) => {
    event.preventDefault()
    setFormError('')
    setFeedback('')
    if (!providerSupported) {
      setFormError(`Provider is unsupported on this host: ${unsupportedReason}`)
      return
    }
    if (!roeProfileId) {
      setFormError('Select an active network RoE profile')
      return
    }
    const targets = splitValues(targetsText)
    if (targets.length === 0) {
      setFormError('Enter at least one target CIDR')
      return
    }
    let ports: number[] | null
    try {
      ports = parsePorts(portsText)
    } catch (error: any) {
      setFormError(error.message)
      return
    }
    if (providerId === 'openwrt' && !routerRef.trim()) {
      setFormError('Select a router profile')
      return
    }
    let options: Record<string, unknown>
    try {
      options = buildOptions()
    } catch (error: any) {
      setFormError(error.message)
      return
    }
    const parsedPeers = Number(peerCount)
    const peers = Number.isInteger(parsedPeers) && parsedPeers > 0 ? parsedPeers : 1
    setBusy(true)
    try {
      const started = await startRemoteInterception({
        session_id: activeSessionId,
        roe_profile_id: roeProfileId,
        provider_id: providerId,
        targets,
        ports,
        protocols: selectedProtocols.length > 0 ? selectedProtocols : null,
        peer_count: peers,
        options,
      })
      setStatus(started)
      setPeerConfig('')
      setShowPeerConfig(false)
      setFeedback(`Remote session active with ${providerId}`)
      await reloadAll()
    } catch (error: any) {
      setFormError(errorDetail(error, 'Could not start remote interception'))
    } finally {
      setBusy(false)
    }
  }

  const handleStop = async () => {
    setFormError('')
    setFeedback('')
    setBusy(true)
    try {
      const stopped = await stopRemoteInterception({
        session_id: activeSessionId,
        provider_id: providerId,
        remote_session_id: status?.remote_session_id ?? null,
        reason: 'operator stopped remote interception',
      })
      setStatus(stopped)
      setFeedback('Remote session stopped')
      await reloadAll()
    } catch (error: any) {
      setFormError(errorDetail(error, 'Could not stop remote interception'))
    } finally {
      setBusy(false)
    }
  }

  const handleConfirmRollback = async (remoteSessionId: string) => {
    setFormError('')
    setFeedback('')
    setBusy(true)
    try {
      const result = await confirmRemoteRollback(remoteSessionId)
      if (result.confirmed) {
        setFeedback('Rollback confirmed: all pending steps were reverted')
      } else {
        const failures = (result.failures ?? []).join('; ') || 'unknown failure'
        setFeedback(`Rollback incomplete: ${failures}`)
      }
      await reloadAll()
    } catch (error: any) {
      setFormError(errorDetail(error, 'Could not confirm rollback'))
    } finally {
      setBusy(false)
    }
  }

  const loadPeerConfig = async () => {
    if (!status?.remote_session_id) return
    setFormError('')
    try {
      const config = await getRemotePeerConfig(status.remote_session_id)
      setPeerConfig(config)
      setShowPeerConfig(true)
    } catch (error: any) {
      setFormError(errorDetail(error, 'Could not load peer config'))
    }
  }

  const toggleProtocol = (protocol: string) => {
    setSelectedProtocols((current) =>
      current.includes(protocol) ? current.filter((item) => item !== protocol) : [...current, protocol],
    )
  }

  const statusState = status?.state?.toLowerCase() ?? 'idle'
  const isActive = statusState === 'active' || Boolean(status?.active)
  const capabilityEntries = Object.entries(status?.capabilities ?? {})

  return (
    <div className="flex h-full flex-col overflow-y-auto bg-gray-950 p-4 text-gray-200">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-lg font-semibold text-white">
            <Wifi size={18} className="text-purple-400" aria-hidden="true" />
            Remote Interception
          </h1>
          <p className="mt-1 text-xs text-gray-500">
            Authorized beyond-the-LAN interception with signed network RoE, explicit scope, host OS isolation, and a
            WireGuard or OpenWrt router provider. Every remote path is audited and rolled back on stop or restart.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void reloadAll()}
          className="flex items-center gap-1.5 rounded border border-gray-700 bg-gray-900 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800"
        >
          <RefreshCw size={13} aria-hidden="true" />
          Refresh status
        </button>
      </div>

      {pageError && (
        <div role="alert" className="mb-3 rounded border border-red-500/30 bg-red-500/10 px-3 py-2 text-xs text-red-300">
          {pageError}
        </div>
      )}
      {feedback && (
        <div role="status" className="mb-3 rounded border border-green-500/30 bg-green-500/10 px-3 py-2 text-xs text-green-300">
          {feedback}
        </div>
      )}

      <div className="mb-4 flex items-start gap-2 rounded border border-amber-500/20 bg-amber-500/5 px-3 py-2 text-xs text-amber-200/90">
        <ShieldAlert size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
        <span>
          Only use this feature with a signed Rules of Engagement, explicit target authorization, and an authorized lab
          or engagement network. The host kill switch is always on and cannot be disabled from this page.
        </span>
      </div>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <section
          className="rounded-lg border border-gray-800 bg-gray-900/50 p-4"
          aria-labelledby="remote-status-heading"
        >
          <div className="mb-3 flex items-center gap-2">
            <Activity size={16} className="text-purple-400" aria-hidden="true" />
            <h2 id="remote-status-heading" className="text-sm font-semibold text-gray-200">
              Remote session status
            </h2>
          </div>
          <label className="mb-2 block text-xs text-gray-400">
            Provider
            <select
              aria-label="Provider"
              value={providerId}
              onChange={(event) => {
                setProviderId(event.target.value)
                setShowPeerConfig(false)
                setPeerConfig('')
              }}
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            >
              {providers.length === 0 && <option value="wireguard">WireGuard VPN</option>}
              {providers.map((provider) => (
                <option key={provider.provider_id} value={provider.provider_id}>
                  {provider.provider_id === 'openwrt' ? 'OpenWrt router (SSH)' : 'WireGuard VPN'}
                </option>
              ))}
            </select>
          </label>
          <div className="mb-2 flex items-center gap-2 text-xs">
            <span className="text-gray-500">State</span>
            <span
              data-testid="remote-status-state"
              className={
                isActive
                  ? 'rounded bg-green-500/15 px-2 py-0.5 font-medium text-green-300'
                  : statusState === 'needs_rollback' || status?.rollback_pending
                    ? 'rounded bg-amber-500/15 px-2 py-0.5 font-medium text-amber-300'
                    : 'rounded bg-gray-700/60 px-2 py-0.5 font-medium text-gray-300'
              }
            >
              {statusState}
            </span>
            {status?.rollback_pending && (
              <span className="flex items-center gap-1 rounded bg-amber-500/10 px-2 py-0.5 text-amber-300">
                <AlertTriangle size={11} aria-hidden="true" />
                rollback pending
              </span>
            )}
          </div>
          {selectedProvider && !providerSupported && (
            <p
              data-testid="provider-unsupported"
              className="mb-2 rounded border border-amber-500/20 bg-amber-500/5 px-2 py-1.5 text-xs text-amber-300"
            >
              Unsupported on this host: {unsupportedReason}
            </p>
          )}
          <div className="mb-2 flex items-center gap-2 rounded border border-gray-800 bg-gray-950/60 px-2 py-1.5 text-xs">
            <span className="text-gray-500">Kill switch</span>
            <span className="flex items-center gap-1 text-green-300">
              <Eye size={12} aria-hidden="true" />
              always on
            </span>
          </div>
          {status?.targets && status.targets.length > 0 && (
            <div className="mb-2 text-xs text-gray-400">
              <span className="text-gray-500">Active targets:</span> {status.targets.join(', ')}
            </div>
          )}
          {status?.error_code && (
            <p role="alert" className="mb-2 text-xs text-red-300">
              {status.error_code}
              {status.error ? `: ${status.error}` : ''}
            </p>
          )}
          {status?.warnings && status.warnings.length > 0 && (
            <ul className="mb-2 list-disc space-y-1 pl-4 text-xs text-amber-300">
              {status.warnings.map((warning) => (
                <li key={warning}>{warning}</li>
              ))}
            </ul>
          )}
          {capabilityEntries.length > 0 && (
            <dl className="mb-3 grid grid-cols-2 gap-x-3 gap-y-1 text-[11px] text-gray-400">
              {capabilityEntries.slice(0, 12).map(([key, value]) => (
                <div key={key} className="flex gap-1">
                  <dt className="text-gray-500">{key}:</dt>
                  <dd className="truncate">{String(value)}</dd>
                </div>
              ))}
            </dl>
          )}
          <div className="flex flex-wrap gap-2">
            {isActive && (
              <button
                type="button"
                onClick={() => void handleStop()}
                disabled={busy}
                className="flex items-center gap-1.5 rounded bg-red-600/80 px-3 py-1.5 text-xs font-medium text-white hover:bg-red-600 disabled:opacity-50"
              >
                <Square size={12} aria-hidden="true" />
                Stop Remote Interception
              </button>
            )}
            {status?.rollback_pending && status.remote_session_id && (
              <button
                type="button"
                onClick={() => void handleConfirmRollback(status.remote_session_id as string)}
                disabled={busy}
                className="flex items-center gap-1.5 rounded bg-amber-600/80 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-600 disabled:opacity-50"
              >
                <AlertTriangle size={12} aria-hidden="true" />
                Confirm rollback
              </button>
            )}
            {isActive && providerId === 'wireguard' && status?.remote_session_id && (
              <button
                type="button"
                onClick={() => {
                  if (showPeerConfig) {
                    setShowPeerConfig(false)
                    setPeerConfig('')
                  } else {
                    void loadPeerConfig()
                  }
                }}
                className="flex items-center gap-1.5 rounded border border-gray-700 px-3 py-1.5 text-xs text-gray-300 hover:bg-gray-800"
              >
                {showPeerConfig ? <EyeOff size={12} aria-hidden="true" /> : <Eye size={12} aria-hidden="true" />}
                {showPeerConfig ? 'Hide peer config' : 'Show peer config'}
              </button>
            )}
          </div>
          {showPeerConfig && peerConfig && (
            <pre
              data-testid="remote-peer-config"
              className="mt-3 max-h-48 overflow-auto rounded border border-gray-800 bg-black/60 p-2 font-mono text-[10px] text-gray-300"
            >
              {peerConfig}
            </pre>
          )}
        </section>

        <section
          className="rounded-lg border border-gray-800 bg-gray-900/50 p-4 xl:col-span-2"
          aria-labelledby="remote-start-heading"
        >
          <div className="mb-3 flex items-center gap-2">
            <Play size={16} className="text-purple-400" aria-hidden="true" />
            <h2 id="remote-start-heading" className="text-sm font-semibold text-gray-200">
              Start remote interception
            </h2>
          </div>
          <form onSubmit={handleStart} className="grid grid-cols-1 gap-3 md:grid-cols-3">
            <label className="text-xs text-gray-400">
              Network RoE profile
              <select
                aria-label="Network RoE profile"
                value={roeProfileId}
                onChange={(event) => setRoeProfileId(event.target.value)}
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
              >
                <option value="">— select active signed RoE —</option>
                {roeProfiles.map((profile) => (
                  <option key={profile.id} value={profile.id}>
                    {profile.name}
                    {profile.active ? '' : ' (inactive)'}
                    {profile.signature_valid ? '' : ' (invalid signature)'}
                  </option>
                ))}
              </select>
            </label>
            <label className="text-xs text-gray-400 md:col-span-2">
              Targets (CIDR, one per line or comma separated)
              <textarea
                aria-label="Targets"
                value={targetsText}
                onChange={(event) => setTargetsText(event.target.value)}
                placeholder="203.0.113.10/32"
                rows={2}
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 font-mono text-xs text-gray-200"
              />
            </label>
            <label className="text-xs text-gray-400">
              Ports (optional)
              <input
                aria-label="Ports"
                value={portsText}
                onChange={(event) => setPortsText(event.target.value)}
                placeholder="80, 443"
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
              />
            </label>
            <div className="md:col-span-2">
              <span className="text-xs text-gray-400">Protocols (optional)</span>
              <div className="mt-1 flex items-center gap-4">
                {PROTOCOLS.map((protocol) => (
                  <label key={protocol} className="flex items-center gap-1.5 text-xs text-gray-300">
                    <input
                      type="checkbox"
                      aria-label={protocol.toUpperCase()}
                      checked={selectedProtocols.includes(protocol)}
                      onChange={() => toggleProtocol(protocol)}
                    />
                    {protocol.toUpperCase()}
                  </label>
                ))}
              </div>
            </div>
            <label className="text-xs text-gray-400">
              Peer count
              <input
                aria-label="Peer count"
                type="number"
                min={1}
                max={4096}
                value={peerCount}
                onChange={(event) => setPeerCount(event.target.value)}
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
              />
            </label>
            {providerId === 'openwrt' ? (
              <>
                <label className="text-xs text-gray-400">
                  Router profile
                  <select
                    aria-label="Router profile"
                    value={routerRef}
                    onChange={(event) => setRouterRef(event.target.value)}
                    className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                  >
                    <option value="">— select router profile —</option>
                    {routers.map((router) => (
                      <option key={router.name} value={router.name}>
                        {router.name} ({router.host})
                      </option>
                    ))}
                  </select>
                </label>
                <label className="text-xs text-gray-400">
                  Mode
                  <select
                    aria-label="Mode"
                    value={mode}
                    onChange={(event) => setMode(event.target.value as 'redirect' | 'span' | 'both')}
                    className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                  >
                    <option value="redirect">Redirect (nft DNAT to Nyx)</option>
                    <option value="span">SPAN mirror only</option>
                    <option value="both">Both</option>
                  </select>
                </label>
                <label className="text-xs text-gray-400">
                  LAN interface
                  <input
                    aria-label="LAN interface"
                    value={lanInterface}
                    onChange={(event) => setLanInterface(event.target.value)}
                    placeholder="br-lan"
                    className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                  />
                </label>
                {(mode === 'redirect' || mode === 'both') && (
                  <>
                    <label className="text-xs text-gray-400">
                      Nyx endpoint
                      <input
                        aria-label="Nyx endpoint"
                        value={nyxEndpoint}
                        onChange={(event) => setNyxEndpoint(event.target.value)}
                        placeholder="192.0.2.50"
                        className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                      />
                    </label>
                    <label className="text-xs text-gray-400">
                      Redirect port
                      <input
                        aria-label="Redirect port"
                        type="number"
                        min={1}
                        max={65535}
                        value={redirectPort}
                        onChange={(event) => setRedirectPort(event.target.value)}
                        className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                      />
                    </label>
                  </>
                )}
                {(mode === 'span' || mode === 'both') && (
                  <label className="text-xs text-gray-400">
                    SPAN destination interface
                    <input
                      aria-label="SPAN destination interface"
                      value={spanTarget}
                      onChange={(event) => setSpanTarget(event.target.value)}
                      placeholder="eth1"
                      className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                    />
                  </label>
                )}
              </>
            ) : (
              <>
                <label className="text-xs text-gray-400">
                  WireGuard interface
                  <input
                    aria-label="WireGuard interface"
                    value={wgInterface}
                    onChange={(event) => setWgInterface(event.target.value)}
                    className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                  />
                </label>
                <label className="text-xs text-gray-400">
                  Listen port
                  <input
                    aria-label="Listen port"
                    type="number"
                    min={1}
                    max={65535}
                    value={wgListenPort}
                    onChange={(event) => setWgListenPort(event.target.value)}
                    className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                  />
                </label>
                <label className="text-xs text-gray-400">
                  Proxy port
                  <input
                    aria-label="Proxy port"
                    type="number"
                    min={1}
                    max={65535}
                    value={wgProxyPort}
                    onChange={(event) => setWgProxyPort(event.target.value)}
                    className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                  />
                </label>
                <label className="text-xs text-gray-400">
                  Peer endpoint (optional)
                  <input
                    aria-label="Peer endpoint"
                    value={wgPeerEndpoint}
                    onChange={(event) => setWgPeerEndpoint(event.target.value)}
                    placeholder="vpn.example.net:51820"
                    className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
                  />
                </label>
              </>
            )}
            <div className="md:col-span-3">
              <button
                type="submit"
                disabled={busy || loading || !providerSupported}
                className="flex items-center gap-1.5 rounded bg-purple-600 px-4 py-2 text-xs font-medium text-white hover:bg-purple-500 disabled:cursor-not-allowed disabled:opacity-50"
              >
                <Play size={13} aria-hidden="true" />
                Start Remote Interception
              </button>
            </div>
          </form>
          {formError && (
            <p role="alert" data-testid="remote-start-error" className="mt-3 text-xs text-red-400">
              {formError}
            </p>
          )}
        </section>
      </div>

      <section
        className="mt-4 rounded-lg border border-gray-800 bg-gray-900/50 p-4"
        aria-labelledby="remote-sessions-heading"
      >
        <div className="mb-3 flex items-center gap-2">
          <AlertTriangle size={16} className="text-purple-400" aria-hidden="true" />
          <h2 id="remote-sessions-heading" className="text-sm font-semibold text-gray-200">
            Remote sessions
          </h2>
        </div>
        {sessions.length === 0 ? (
          <p className="text-xs text-gray-500">No remote sessions for this engagement yet.</p>
        ) : (
          <ul className="space-y-2">
            {sessions.map((session) => (
              <li
                key={session.id}
                className="rounded border border-gray-800 bg-gray-950/60 px-3 py-2 text-xs text-gray-300"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span>
                    <strong className="text-gray-200">{session.provider_id}</strong>
                    <span className="ml-2 rounded bg-gray-800 px-1.5 py-0.5 text-[11px] text-gray-300">
                      {session.status}
                    </span>
                    <span className="ml-2 font-mono text-[10px] text-gray-500">{session.id}</span>
                  </span>
                  {(session.rollback_pending || session.status === 'needs_rollback') && (
                    <button
                      type="button"
                      onClick={() => void handleConfirmRollback(session.id)}
                      disabled={busy}
                      aria-label={`Confirm rollback for session ${session.id}`}
                      className="rounded bg-amber-600/80 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-amber-600 disabled:opacity-50"
                    >
                      Confirm rollback
                    </button>
                  )}
                </div>
                <div className="mt-1 text-[11px] text-gray-500">
                  targets: {session.targets.length > 0 ? session.targets.join(', ') : '—'}
                  {session.error_code ? ` · error: ${session.error_code}` : ''}
                  {session.journal.length > 0
                    ? ` · rollback steps: ${session.journal
                        .map((step) => `${step.resource_type}=${step.status}`)
                        .join(', ')}`
                    : ''}
                </div>
              </li>
            ))}
          </ul>
        )}
      </section>

      <div className="mt-4">
        <RouterProfilesSection routers={routers} onRefresh={reloadAll} />
      </div>
      <div className="mt-4">
        <NetworkPolicySection
          sessionId={activeSessionId}
          scopeRules={scopeRules}
          roeProfiles={roeProfiles}
          onRefresh={reloadAll}
        />
      </div>
    </div>
  )
}

export default RemoteInterception
