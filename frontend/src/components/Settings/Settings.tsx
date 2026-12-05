import { useState, useEffect } from 'react'
import { Settings2, Save, EyeOff } from 'lucide-react'
import {
  getAllSettings,
  updateProxySettings,
  getStealth,
  updateStealth,
  AllSettings,
  StealthState,
} from '../../api/endpoints/settings'

export function Settings() {
  const [settings, setSettings] = useState<AllSettings | null>(null)
  const [host, setHost] = useState('')
  const [port, setPort] = useState(8080)
  const [mode, setMode] = useState('regular')
  const [saving, setSaving] = useState(false)
  const [msg, setMsg] = useState('')
  const [loadError, setLoadError] = useState('')

  const [stealth, setStealth] = useState<StealthState | null>(null)
  const [stealthProfile, setStealthProfile] = useState('balanced')
  const [savingStealth, setSavingStealth] = useState(false)
  const [stealthMsg, setStealthMsg] = useState('')

  useEffect(() => {
    let mounted = true
    getAllSettings().then(s => {
      if (!mounted) return
      setSettings(s)
      setHost(s.proxy.host)
      setPort(s.proxy.port)
      setMode(s.proxy.mode)
    }).catch((e: any) => {
      if (!mounted) return
      // No silent catch: the operator must know settings could not load.
      setLoadError(e?.response?.data?.detail || e?.message || 'Could not load settings')
    })
    getStealth().then(s => {
      if (!mounted) return
      setStealth(s)
      setStealthProfile(s.profile)
    }).catch(() => { /* the error state above already reports backend trouble */ })
    return () => { mounted = false }
  }, [])

  const handleSave = async () => {
    setSaving(true); setMsg('')
    try {
      const r = await updateProxySettings({ host, port, mode })
      setHost(r.host); setPort(r.port); setMode(r.mode)
      setMsg('Proxy settings updated')
    } catch (e: any) {
      setMsg(e?.response?.data?.detail || 'Failed to save')
    } finally { setSaving(false) }
  }

  const handleSaveStealth = async () => {
    setSavingStealth(true); setStealthMsg('')
    try {
      const r = await updateStealth(stealthProfile)
      setStealth(r)
      setStealthMsg(`Stealth profile set to ${r.profile}`)
    } catch (e: any) {
      setStealthMsg(e?.response?.data?.detail || 'Failed to update the stealth profile')
    } finally { setSavingStealth(false) }
  }

  return (
    <div className="p-6 max-w-2xl mx-auto space-y-6">
      <div className="flex items-center gap-3">
        <Settings2 className="w-6 h-6 text-purple-400" />
        <h1 className="text-xl font-bold text-gray-100">Settings</h1>
      </div>

      {loadError && (
        <div role="alert" className="p-3 rounded bg-red-500/10 border border-red-500/30 text-xs text-red-300">
          {loadError}
        </div>
      )}

      {settings && (
        <div className="bg-gray-900 border border-gray-800 rounded-lg p-5 space-y-4">
          <div className="text-xs text-gray-500">System</div>
          <div className="grid grid-cols-2 gap-4">
            <div><span className="text-xs text-gray-500">API Host</span><p className="text-sm text-gray-200 font-mono">{settings.api_host}</p></div>
            <div><span className="text-xs text-gray-500">API Port</span><p className="text-sm text-gray-200 font-mono">{settings.api_port}</p></div>
          </div>
        </div>
      )}

      <div className="bg-gray-900 border border-gray-800 rounded-lg p-5 space-y-4">
        <h2 className="text-sm font-semibold text-gray-300">Proxy Settings</h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs text-gray-500 mb-1">Listen Host</label>
            <input className="w-full bg-gray-800 border border-gray-700 rounded px-3 py-2 text-sm text-gray-200" value={host} onChange={e => setHost(e.target.value)} />
          </div>
          <div>
            <label className="block text-xs text-gray-500 mb-1">Port</label>
            <input className="w-full bg-gray-800 border border-gray-700 rounded px-3 py-2 text-sm text-gray-200" type="number" value={port} onChange={e => setPort(Number(e.target.value))} />
          </div>
          <div>
            <label className="block text-xs text-gray-500 mb-1">Mode</label>
            <select className="w-full bg-gray-800 border border-gray-700 rounded px-3 py-2 text-sm text-gray-200" value={mode} onChange={e => setMode(e.target.value)}>
              <option value="regular">Regular</option>
              <option value="transparent">Transparent</option>
              <option value="both">Both</option>
            </select>
          </div>
        </div>
        <button onClick={handleSave} disabled={saving} className="bg-purple-600 hover:bg-purple-700 disabled:opacity-40 px-4 py-2 rounded text-sm font-medium text-white flex items-center gap-2 transition-colors">
          <Save className="w-4 h-4" /> {saving ? 'Saving...' : 'Save'}
        </button>
        {msg && <p className="text-xs text-green-400">{msg}</p>}
      </div>

      <div className="bg-gray-900 border border-gray-800 rounded-lg p-5 space-y-4">
        <div className="flex items-center gap-2">
          <EyeOff className="w-4 h-4 text-purple-400" />
          <h2 className="text-sm font-semibold text-gray-300">Scan Stealth</h2>
        </div>
        <p className="text-xs text-gray-500">
          Controls how active scans, fuzzing, discovery and automation reach the target.
          Requests are spaced per host with jitter, browser-like headers replace the
          product signature, and a 403/429/503 response slows the scan down automatically.
          The repeater and the proxy never alter your request.
        </p>
        <div>
          <label className="block text-xs text-gray-500 mb-1">Profile</label>
          <select
            className="w-full bg-gray-800 border border-gray-700 rounded px-3 py-2 text-sm text-gray-200"
            value={stealthProfile}
            onChange={e => setStealthProfile(e.target.value)}
          >
            {Object.entries(stealth?.available_profiles || {
              off: { description: 'No shaping', min_interval_ms: 0, jitter_ms: 0 },
              balanced: { description: 'Default', min_interval_ms: 50, jitter_ms: 150 },
              paranoid: { description: 'Slow and irregular', min_interval_ms: 400, jitter_ms: 800 },
            } as any).map(([name, info]: [string, any]) => (
              <option key={name} value={name}>
                {name} — {info.min_interval_ms} ms + {info.jitter_ms} ms jitter
              </option>
            ))}
          </select>
          <p className="text-[11px] text-gray-600 mt-1">
            {(stealth?.available_profiles?.[stealthProfile]?.description) || ''}
          </p>
        </div>
        <button onClick={handleSaveStealth} disabled={savingStealth} className="bg-purple-600 hover:bg-purple-700 disabled:opacity-40 px-4 py-2 rounded text-sm font-medium text-white flex items-center gap-2 transition-colors">
          <Save className="w-4 h-4" /> {savingStealth ? 'Saving...' : 'Apply'}
        </button>
        {stealthMsg && <p className="text-xs text-green-400">{stealthMsg}</p>}
        {stealth && (
          <div className="grid grid-cols-2 md:grid-cols-4 gap-3 border-t border-gray-800 pt-3">
            <div><span className="text-[10px] text-gray-500">Paced requests</span><p className="text-sm text-gray-200 font-mono">{stealth.stats.requests_paced}</p></div>
            <div><span className="text-[10px] text-gray-500">Blocked answers</span><p className="text-sm text-gray-200 font-mono">{stealth.stats.blocked_responses}</p></div>
            <div><span className="text-[10px] text-gray-500">Backoffs</span><p className="text-sm text-gray-200 font-mono">{stealth.stats.backoffs}</p></div>
            <div><span className="text-[10px] text-gray-500">Hosts tracked</span><p className="text-sm text-gray-200 font-mono">{stealth.hosts_tracked}</p></div>
          </div>
        )}
      </div>
    </div>
  )
}
