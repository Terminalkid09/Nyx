import { useEffect, useState } from 'react'
import { ShieldCheck, ShieldAlert, Loader2 } from 'lucide-react'

interface CaptureStatus {
  supported: boolean
  state: 'not-needed' | 'missing' | 'ready' | 'stale'
  installedPath: string
  declinedVersion: string | null
  version: string
}

export function LinuxCapture() {
  const [status, setStatus] = useState<CaptureStatus | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const bridge = (window as any).nyxDesktop
  useEffect(() => {
    if (!bridge?.getLinuxCaptureStatus) return
    bridge.getLinuxCaptureStatus().then(setStatus).catch(() => {})
  }, [bridge])

  if (!status?.supported) return null

  const install = async () => {
    setBusy(true)
    setError('')
    try {
      const next = await bridge.installLinuxCapture()
      setStatus(next)
      if (next?.state !== 'ready') setError('The helper was not installed.')
    } catch (e: any) {
      setError(e?.message || 'The helper could not be installed.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="bg-gray-900 border border-gray-800 rounded-lg p-5 space-y-3">
      <div className="flex items-center gap-2">
        {status.state === 'ready'
          ? <ShieldCheck className="w-4 h-4 text-green-400" />
          : <ShieldAlert className="w-4 h-4 text-amber-400" />}
        <h2 className="text-sm font-semibold text-gray-300">Linux capture</h2>
      </div>
      <p className="text-xs text-gray-500">
        Regular proxy capture works without elevation. Transparent MITM, LAN capture
        and raw sockets need a root-owned backend with CAP_NET_RAW and CAP_NET_ADMIN.
      </p>
      <div className="text-xs">
        <span className="text-gray-500">Status: </span>
        <span className={status.state === 'ready' ? 'text-green-400' : 'text-amber-300'}>
          {status.state === 'ready' ? 'helper installed and current' : status.state === 'stale' ? 'helper needs an update' : 'helper not installed'}
        </span>
      </div>
      {status.state !== 'ready' && (
        <button
          onClick={install}
          disabled={busy}
          className="flex items-center gap-2 rounded bg-purple-600 px-4 py-2 text-sm font-medium text-white hover:bg-purple-700 disabled:opacity-40"
        >
          {busy ? <Loader2 size={14} className="animate-spin" /> : <ShieldCheck size={14} />}
          {busy ? 'Installing…' : 'Install capture helper'}
        </button>
      )}
      {error && <p role="alert" className="text-xs text-red-400">{error}</p>}
      <p className="text-[10px] text-gray-600 font-mono break-all">{status.installedPath}</p>
    </div>
  )
}
