import { useState } from 'react'
import { Network, ScrollText, Trash2 } from 'lucide-react'
import {
  createNetworkRoe,
  createScopeRule,
  deleteNetworkRoe,
  deleteScopeRule,
  errorDetail,
  setNetworkRoeActive,
  type NetworkRoEProfile,
  type NetworkScopeRule,
} from '../../api/endpoints/remoteInterception'

interface Props {
  sessionId: string
  scopeRules: NetworkScopeRule[]
  roeProfiles: NetworkRoEProfile[]
  onRefresh: () => Promise<void> | void
}

function parseList(value: string): string[] {
  return value
    .split(/[\n,]+/)
    .map((entry) => entry.trim())
    .filter(Boolean)
}

function parsePorts(value: string): number[] {
  const entries = parseList(value)
  const ports: number[] = []
  for (const entry of entries) {
    if (!/^\d+$/.test(entry)) throw new Error(`Invalid port: ${entry}`)
    const port = Number(entry)
    if (port < 1 || port > 65535) throw new Error(`Port out of range: ${entry}`)
    ports.push(port)
  }
  return ports
}

export function NetworkPolicySection({ sessionId, scopeRules, roeProfiles, onRefresh }: Props) {
  const [scopeName, setScopeName] = useState('')
  const [ruleType, setRuleType] = useState<'include' | 'exclude'>('include')
  const [cidr, setCidr] = useState('')
  const [scopePorts, setScopePorts] = useState('')
  const [scopeProtocols, setScopeProtocols] = useState('')
  const [scopeError, setScopeError] = useState('')
  const [scopeMessage, setScopeMessage] = useState('')
  const [scopeBusy, setScopeBusy] = useState(false)

  const [roeName, setRoeName] = useState('')
  const [roeTargets, setRoeTargets] = useState('')
  const [roeExclusions, setRoeExclusions] = useState('')
  const [roePorts, setRoePorts] = useState('')
  const [roeProtocols, setRoeProtocols] = useState('')
  const [maxPeers, setMaxPeers] = useState('1')
  const [maxSessions, setMaxSessions] = useState('1')
  const [roeError, setRoeError] = useState('')
  const [roeMessage, setRoeMessage] = useState('')
  const [roeBusy, setRoeBusy] = useState(false)

  const submitScope = async (event: React.FormEvent) => {
    event.preventDefault()
    setScopeError('')
    setScopeMessage('')
    if (!scopeName.trim() || !cidr.trim()) {
      setScopeError('Rule name and CIDR are required')
      return
    }
    let ports: number[]
    try {
      ports = parsePorts(scopePorts)
    } catch (error: any) {
      setScopeError(error.message)
      return
    }
    setScopeBusy(true)
    try {
      await createScopeRule({
        session_id: sessionId,
        name: scopeName.trim(),
        rule_type: ruleType,
        cidr: cidr.trim(),
        ports,
        protocols: parseList(scopeProtocols).map((item) => item.toLowerCase()),
        enabled: true,
        order: 0,
      })
      setScopeName('')
      setCidr('')
      setScopePorts('')
      setScopeProtocols('')
      setScopeMessage('Scope rule added')
      await onRefresh()
    } catch (error: any) {
      setScopeError(errorDetail(error, 'Could not add scope rule'))
    } finally {
      setScopeBusy(false)
    }
  }

  const removeScopeRule = async (rule: NetworkScopeRule) => {
    setScopeError('')
    try {
      await deleteScopeRule(rule.id)
      await onRefresh()
    } catch (error: any) {
      setScopeError(errorDetail(error, 'Could not delete scope rule'))
    }
  }

  const submitRoe = async (event: React.FormEvent) => {
    event.preventDefault()
    setRoeError('')
    setRoeMessage('')
    const targets = parseList(roeTargets)
    if (!roeName.trim() || targets.length === 0) {
      setRoeError('Profile name and at least one target CIDR are required')
      return
    }
    let ports: number[]
    try {
      ports = parsePorts(roePorts)
    } catch (error: any) {
      setRoeError(error.message)
      return
    }
    setRoeBusy(true)
    try {
      await createNetworkRoe({
        name: roeName.trim(),
        targets,
        exclusions: parseList(roeExclusions),
        ports,
        protocols: parseList(roeProtocols).map((item) => item.toLowerCase()),
        max_peers: Math.max(1, Number(maxPeers) || 1),
        max_sessions: Math.max(1, Number(maxSessions) || 1),
      })
      setRoeName('')
      setRoeTargets('')
      setRoeExclusions('')
      setRoePorts('')
      setRoeProtocols('')
      setRoeMessage('Network RoE profile created and signed')
      await onRefresh()
    } catch (error: any) {
      setRoeError(errorDetail(error, 'Could not create network RoE profile'))
    } finally {
      setRoeBusy(false)
    }
  }

  const toggleRoe = async (profile: NetworkRoEProfile) => {
    setRoeError('')
    try {
      await setNetworkRoeActive(profile.id, !profile.active)
      await onRefresh()
    } catch (error: any) {
      setRoeError(errorDetail(error, 'Could not update network RoE profile'))
    }
  }

  const removeRoe = async (profile: NetworkRoEProfile) => {
    setRoeError('')
    try {
      await deleteNetworkRoe(profile.id)
      await onRefresh()
    } catch (error: any) {
      setRoeError(errorDetail(error, 'Could not delete network RoE profile'))
    }
  }

  return (
    <div className="space-y-4">
      <section className="rounded-lg border border-gray-800 bg-gray-900/50 p-4" aria-labelledby="remote-scope-heading">
        <div className="mb-3 flex items-center gap-2">
          <Network size={16} className="text-purple-400" aria-hidden="true" />
          <h2 id="remote-scope-heading" className="text-sm font-semibold text-gray-200">
            Network scope rules
          </h2>
        </div>
        <p className="mb-3 text-xs text-gray-500">
          Explicit CIDR allowlist for the active engagement session. Remote interception fails closed without a
          matching include rule.
        </p>
        <form onSubmit={submitScope} className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <label className="text-xs text-gray-400">
            Scope rule name
            <input
              aria-label="Scope rule name"
              value={scopeName}
              onChange={(event) => setScopeName(event.target.value)}
              placeholder="lab include"
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            Rule type
            <select
              aria-label="Rule type"
              value={ruleType}
              onChange={(event) => setRuleType(event.target.value as 'include' | 'exclude')}
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            >
              <option value="include">Include</option>
              <option value="exclude">Exclude</option>
            </select>
          </label>
          <label className="text-xs text-gray-400">
            Scope CIDR
            <input
              aria-label="Scope CIDR"
              value={cidr}
              onChange={(event) => setCidr(event.target.value)}
              placeholder="198.51.100.10/32"
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            Scope ports (optional)
            <input
              aria-label="Scope ports"
              value={scopePorts}
              onChange={(event) => setScopePorts(event.target.value)}
              placeholder="80, 443"
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            Scope protocols (optional)
            <input
              aria-label="Scope protocols"
              value={scopeProtocols}
              onChange={(event) => setScopeProtocols(event.target.value)}
              placeholder="tcp"
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <div className="flex items-end">
            <button
              type="submit"
              disabled={scopeBusy}
              className="rounded bg-purple-600/30 px-3 py-1.5 text-xs text-purple-200 hover:bg-purple-600/40 disabled:opacity-50"
            >
              Add scope rule
            </button>
          </div>
        </form>
        {scopeError && (
          <p role="alert" className="mt-2 text-xs text-red-400">
            {scopeError}
          </p>
        )}
        {scopeMessage && (
          <p role="status" className="mt-2 text-xs text-green-400">
            {scopeMessage}
          </p>
        )}
        <ul className="mt-3 space-y-1.5">
          {scopeRules.length === 0 && <li className="text-xs text-gray-500">No scope rules for this session.</li>}
          {scopeRules.map((rule) => (
            <li
              key={rule.id}
              className="flex items-center justify-between gap-2 rounded border border-gray-800 bg-gray-950/60 px-2.5 py-1.5 text-xs"
            >
              <span className="text-gray-300">
                <span
                  className={
                    rule.rule_type === 'include'
                      ? 'mr-2 rounded bg-green-500/10 px-1.5 py-0.5 text-green-300'
                      : 'mr-2 rounded bg-red-500/10 px-1.5 py-0.5 text-red-300'
                  }
                >
                  {rule.rule_type}
                </span>
                {rule.name} · {rule.cidr}
                {rule.ports.length > 0 ? ` · ports ${rule.ports.join(', ')}` : ''}
                {rule.protocols.length > 0 ? ` · ${rule.protocols.join(', ')}` : ''}
              </span>
              <button
                type="button"
                onClick={() => removeScopeRule(rule)}
                aria-label={`Delete scope rule ${rule.name}`}
                className="rounded p-1 text-gray-500 hover:bg-red-500/10 hover:text-red-400"
              >
                <Trash2 size={12} aria-hidden="true" />
              </button>
            </li>
          ))}
        </ul>
      </section>

      <section className="rounded-lg border border-gray-800 bg-gray-900/50 p-4" aria-labelledby="remote-roe-heading">
        <div className="mb-3 flex items-center gap-2">
          <ScrollText size={16} className="text-purple-400" aria-hidden="true" />
          <h2 id="remote-roe-heading" className="text-sm font-semibold text-gray-200">
            Network Rules of Engagement
          </h2>
        </div>
        <p className="mb-3 text-xs text-gray-500">
          HMAC-signed network RoE profiles required for remote interception. Edits outside the API invalidate the
          signature and fail closed.
        </p>
        <form onSubmit={submitRoe} className="grid grid-cols-1 gap-3 md:grid-cols-3">
          <label className="text-xs text-gray-400">
            Network RoE name
            <input
              aria-label="Network RoE name"
              value={roeName}
              onChange={(event) => setRoeName(event.target.value)}
              placeholder="lab network RoE"
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            RoE targets
            <textarea
              aria-label="RoE targets"
              value={roeTargets}
              onChange={(event) => setRoeTargets(event.target.value)}
              placeholder="198.51.100.10/32"
              rows={2}
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            RoE exclusions
            <textarea
              aria-label="RoE exclusions"
              value={roeExclusions}
              onChange={(event) => setRoeExclusions(event.target.value)}
              placeholder="203.0.113.128/25"
              rows={2}
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            RoE ports
            <input
              aria-label="RoE ports"
              value={roePorts}
              onChange={(event) => setRoePorts(event.target.value)}
              placeholder="80, 443"
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <label className="text-xs text-gray-400">
            RoE protocols
            <input
              aria-label="RoE protocols"
              value={roeProtocols}
              onChange={(event) => setRoeProtocols(event.target.value)}
              placeholder="tcp"
              className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
            />
          </label>
          <div className="grid grid-cols-2 gap-2">
            <label className="text-xs text-gray-400">
              Max peers
              <input
                aria-label="Max peers"
                type="number"
                min={1}
                max={4096}
                value={maxPeers}
                onChange={(event) => setMaxPeers(event.target.value)}
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
              />
            </label>
            <label className="text-xs text-gray-400">
              Max sessions
              <input
                aria-label="Max sessions"
                type="number"
                min={1}
                max={4096}
                value={maxSessions}
                onChange={(event) => setMaxSessions(event.target.value)}
                className="mt-1 w-full rounded border border-gray-700 bg-gray-950 px-2 py-1.5 text-xs text-gray-200"
              />
            </label>
          </div>
          <div className="md:col-span-3">
            <button
              type="submit"
              disabled={roeBusy}
              className="rounded bg-purple-600/30 px-3 py-1.5 text-xs text-purple-200 hover:bg-purple-600/40 disabled:opacity-50"
            >
              Create network RoE
            </button>
          </div>
        </form>
        {roeError && (
          <p role="alert" className="mt-2 text-xs text-red-400">
            {roeError}
          </p>
        )}
        {roeMessage && (
          <p role="status" className="mt-2 text-xs text-green-400">
            {roeMessage}
          </p>
        )}
        <ul className="mt-3 space-y-2">
          {roeProfiles.length === 0 && <li className="text-xs text-gray-500">No network RoE profiles yet.</li>}
          {roeProfiles.map((profile) => (
            <li
              key={profile.id}
              className="rounded border border-gray-800 bg-gray-950/60 px-2.5 py-2 text-xs text-gray-300"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span>
                  <strong className="text-gray-200">{profile.name}</strong>
                  <span
                    className={
                      profile.active && profile.signature_valid
                        ? 'ml-2 rounded bg-green-500/10 px-1.5 py-0.5 text-green-300'
                        : 'ml-2 rounded bg-amber-500/10 px-1.5 py-0.5 text-amber-300'
                    }
                  >
                    {profile.active ? 'active' : 'inactive'}
                    {profile.signature_valid ? '' : ' · invalid signature'}
                  </span>
                </span>
                <span className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => toggleRoe(profile)}
                    aria-label={`${profile.active ? 'Deactivate' : 'Activate'} RoE ${profile.name}`}
                    className="rounded border border-gray-700 px-2 py-0.5 text-[11px] text-gray-300 hover:bg-gray-800"
                  >
                    {profile.active ? 'Deactivate' : 'Activate'}
                  </button>
                  <button
                    type="button"
                    onClick={() => removeRoe(profile)}
                    aria-label={`Delete RoE ${profile.name}`}
                    className="rounded p-1 text-gray-500 hover:bg-red-500/10 hover:text-red-400"
                  >
                    <Trash2 size={12} aria-hidden="true" />
                  </button>
                </span>
              </div>
              <div className="mt-1 text-[11px] text-gray-500">
                targets: {profile.targets.join(', ')}
                {profile.exclusions.length > 0 ? ` · exclusions: ${profile.exclusions.join(', ')}` : ''}
                {profile.ports.length > 0 ? ` · ports: ${profile.ports.join(', ')}` : ''}
                {profile.protocols.length > 0 ? ` · protocols: ${profile.protocols.join(', ')}` : ''}
                {` · peers ≤ ${profile.max_peers} · sessions ≤ ${profile.max_sessions}`}
              </div>
            </li>
          ))}
        </ul>
      </section>
    </div>
  )
}
