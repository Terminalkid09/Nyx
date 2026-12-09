import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { Globe, History, Repeat, Search, Shield, Zap } from 'lucide-react'
import { ProxyLog } from '../ProxyLog/ProxyLog'
import { Repeater } from '../Repeater/Repeater'
import { Fuzzer } from '../Fuzzer/Fuzzer'
import { ActiveScanner } from '../Scanner/ActiveScanner'
import { HistoryPanel } from './HistoryPanel'
import { BrowserPanel } from './BrowserPanel'
import { fetchCapabilities } from '../../api/endpoints/workbench'

type ToolId = 'history' | 'traffic' | 'repeater' | 'intruder' | 'scanner' | 'browser'

const TOOLS: { id: ToolId; label: string; icon: typeof History; hint: string }[] = [
  { id: 'history', label: 'History', icon: History, hint: 'Every proxy and active-tool request' },
  { id: 'traffic', label: 'Proxy', icon: Shield, hint: 'Live capture and interception' },
  { id: 'repeater', label: 'Repeater', icon: Repeat, hint: 'Edit and resend one request' },
  { id: 'intruder', label: 'Intruder', icon: Zap, hint: 'Payload positions and attacks' },
  { id: 'scanner', label: 'Scanner', icon: Search, hint: 'Active checks and verification' },
  { id: 'browser', label: 'Browser', icon: Globe, hint: 'Integrated browser' },
]

export function Workbench() {
  const [searchParams, setSearchParams] = useSearchParams()
  const requested = searchParams.get('tool') as ToolId | null
  const tool: ToolId = TOOLS.some((item) => item.id === requested) ? (requested as ToolId) : 'history'
  const [capabilities, setCapabilities] = useState<{ http2: boolean; curl_cffi: boolean } | null>(null)
  // Mount a tool the first time it is opened and keep it mounted afterwards.
  // Unmounting on every tab switch destroyed the browser webviews and threw
  // away Repeater/Intruder/Scanner state. Hidden panels stay alive; only their
  // wrapper is hidden from layout and accessibility.
  const [mountedTools, setMountedTools] = useState<Set<ToolId>>(() => new Set<ToolId>(['history']))

  useEffect(() => {
    setMountedTools((current) => {
      if (current.has(tool)) return current
      const next = new Set(current)
      next.add(tool)
      return next
    })
  }, [tool])

  useEffect(() => {
    fetchCapabilities()
      .then((value) => setCapabilities({ http2: value.http2, curl_cffi: value.curl_cffi }))
      .catch(() => setCapabilities(null))
  }, [])

  const selectTool = (id: ToolId) => {
    setSearchParams({ tool: id })
  }

  const active = TOOLS.find((item) => item.id === tool) || TOOLS[0]

  return (
    <div className="flex flex-col h-full bg-gray-900 min-h-0">
      <div className="flex items-center gap-1 px-2 border-b border-gray-800 bg-gray-950/60 overflow-x-auto">
        {TOOLS.map((item) => (
          <button
            key={item.id}
            className={`flex items-center gap-1.5 px-2.5 py-1.5 text-xs border-b-2 transition-colors whitespace-nowrap ${
              tool === item.id
                ? 'border-purple-500 text-purple-300 bg-gray-800/50'
                : 'border-transparent text-gray-400 hover:text-gray-200 hover:bg-gray-800/30'
            }`}
            onClick={() => selectTool(item.id)}
            title={item.hint}
          >
            <item.icon className="w-3.5 h-3.5" />
            {item.label}
          </button>
        ))}
        <div className="flex-1" />
        <div className="hidden md:flex items-center gap-2 px-2 text-[10px] text-gray-500">
          <span className="text-gray-400">{active.hint}</span>
          {capabilities?.http2 && <span className="px-1 rounded border border-gray-700">HTTP/2</span>}
          <span className={`px-1 rounded border ${capabilities?.curl_cffi ? 'border-emerald-800/60 text-emerald-400' : 'border-gray-700'}`}>
            {capabilities?.curl_cffi ? 'curl_cffi ready' : 'httpx'}
          </span>
        </div>
      </div>

      <div className="flex-1 min-h-0">
        {mountedTools.has('history') && (
          <div className={tool === 'history' ? 'h-full' : 'hidden'} aria-hidden={tool !== 'history'}>
            <HistoryPanel active={tool === 'history'} />
          </div>
        )}
        {mountedTools.has('traffic') && (
          <div className={tool === 'traffic' ? 'h-full' : 'hidden'} aria-hidden={tool !== 'traffic'}>
            <ProxyLog />
          </div>
        )}
        {mountedTools.has('repeater') && (
          <div className={tool === 'repeater' ? 'h-full' : 'hidden'} aria-hidden={tool !== 'repeater'}>
            <Repeater />
          </div>
        )}
        {mountedTools.has('intruder') && (
          <div className={tool === 'intruder' ? 'h-full' : 'hidden'} aria-hidden={tool !== 'intruder'}>
            <Fuzzer />
          </div>
        )}
        {mountedTools.has('scanner') && (
          <div className={tool === 'scanner' ? 'h-full' : 'hidden'} aria-hidden={tool !== 'scanner'}>
            <ActiveScanner />
          </div>
        )}
        {mountedTools.has('browser') && (
          <div className={tool === 'browser' ? 'h-full' : 'hidden'} aria-hidden={tool !== 'browser'}>
            <BrowserPanel />
          </div>
        )}
      </div>
    </div>
  )
}
