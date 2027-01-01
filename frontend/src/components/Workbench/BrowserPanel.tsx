import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ElementType,
} from 'react'
import { useLocation, useNavigate, useSearchParams } from 'react-router-dom'
import {
  ArrowLeft,
  ArrowRight,
  Camera,
  Code2,
  Copy,
  Download,
  ExternalLink,
  Globe,
  Loader2,
  Plus,
  RotateCw,
  ScanSearch,
  X,
} from 'lucide-react'

// Electron exposes <webview> only when the host BrowserWindow enables
// webviewTag; this cast keeps TypeScript from treating it as an unknown JSX
// element. The element is inert in a normal browser build.
const Webview = 'webview' as unknown as ElementType

interface BrowserTab {
  id: string
  /** URL mounted once when the tab is created. Navigation does not rewrite it. */
  entryUrl: string
  url: string
  address: string
  title: string
  loading: boolean
  canGoBack: boolean
  canGoForward: boolean
}

interface Capture {
  kind: 'dom' | 'image'
  value: string
  url: string
}

interface ProxyState {
  capture: boolean
  tlsMitm?: boolean
  proxyPort?: number
}

const MAX_TABS = 8
const MAX_DOM_CHARS = 1_000_000
const TAB_STORAGE_KEY = 'nyx.browser.tabs.v1'

function normalize(raw: string): string {
  const value = raw.trim()
  if (!value) return ''
  if (/^(https?:|about:)/i.test(value)) return value
  return `https://${value}`
}

function newTab(rawUrl = ''): BrowserTab {
  const url = normalize(rawUrl)
  const entryUrl = url || 'about:blank'
  return {
    id: crypto.randomUUID?.() || Math.random().toString(36).slice(2, 10),
    entryUrl,
    url: url && url !== 'about:blank' ? url : '',
    address: url && url !== 'about:blank' ? url : '',
    title: 'New tab',
    loading: false,
    canGoBack: false,
    canGoForward: false,
  }
}

function restoreTabs(initialUrl: string): { tabs: BrowserTab[]; activeId: string } {
  const incoming = normalize(initialUrl)
  const fallback = newTab(incoming)
  let restored: BrowserTab[] = []
  let storedActive = ''
  try {
    const raw = typeof sessionStorage !== 'undefined'
      ? sessionStorage.getItem(TAB_STORAGE_KEY)
      : null
    if (raw) {
      const parsed = JSON.parse(raw)
      const seen = new Set<string>()
      storedActive = typeof parsed?.activeId === 'string' ? parsed.activeId : ''
      for (const entry of Array.isArray(parsed?.tabs) ? parsed.tabs : []) {
        if (restored.length >= MAX_TABS || !entry || typeof entry !== 'object') break
        const url = normalize(String(entry.url || entry.entryUrl || ''))
        if (!url || seen.has(url)) continue
        const id = typeof entry.id === 'string' && entry.id ? entry.id : newTab(url).id
        if (seen.has(id)) continue
        seen.add(url)
        seen.add(id)
        restored.push({
          ...newTab(url),
          id,
          entryUrl: url,
          title: typeof entry.title === 'string' && entry.title ? entry.title : 'New tab',
        })
      }
    }
  } catch {
    restored = []
  }

  // An explicit "open in browser" request wins over the restored session.
  if (incoming && !restored.some((tab) => tab.url === incoming) && restored.length < MAX_TABS) {
    const tab = newTab(incoming)
    return { tabs: [...restored, tab], activeId: tab.id }
  }
  if (restored.length === 0) return { tabs: [fallback], activeId: fallback.id }
  return {
    tabs: restored,
    activeId: restored.some((tab) => tab.id === storedActive) ? storedActive : restored[0].id,
  }
}

function targetForHistory(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl)
    if (!/^https?:$/.test(parsed.protocol)) return null
    return `${parsed.host}${parsed.pathname}${parsed.search}`
  } catch {
    return null
  }
}

interface TabViewProps {
  tab: BrowserTab
  active: boolean
  onUpdate: (id: string, patch: Partial<BrowserTab>) => void
  register: (id: string, view: any) => void
}

function TabView({ tab, active, onUpdate, register }: TabViewProps) {
  const ref = useRef<any>(null)
  const latest = useRef(tab)

  useEffect(() => {
    latest.current = tab
  }, [tab])

  useEffect(() => {
    const view = ref.current
    if (!view) return
    register(tab.id, view)

    const onStart = () => onUpdate(tab.id, { loading: true })
    const onStop = () => {
      let nextUrl = latest.current.url
      let title = latest.current.title
      let canGoBack = latest.current.canGoBack
      let canGoForward = latest.current.canGoForward
      try {
        nextUrl = view.getURL?.() || nextUrl
        title = view.getTitle?.() || title
        canGoBack = !!view.canGoBack?.()
        canGoForward = !!view.canGoForward?.()
      } catch {
        // The guest can be destroyed while React unmounts the tab.
      }
      onUpdate(tab.id, {
        loading: false,
        url: nextUrl,
        address: nextUrl,
        title,
        canGoBack,
        canGoForward,
      })
    }
    const onNavigate = (event: any) => {
      const url = event?.url
      if (!url) return
      onUpdate(tab.id, { url, address: url })
    }
    const onTitle = (event: any) => {
      if (typeof event?.title === 'string' && event.title.trim()) {
        onUpdate(tab.id, { title: event.title.trim() })
      }
    }

    view.addEventListener('did-start-loading', onStart)
    view.addEventListener('did-stop-loading', onStop)
    view.addEventListener('did-navigate', onNavigate)
    view.addEventListener('did-navigate-in-page', onNavigate)
    view.addEventListener('page-title-updated', onTitle)
    return () => {
      view.removeEventListener('did-start-loading', onStart)
      view.removeEventListener('did-stop-loading', onStop)
      view.removeEventListener('did-navigate', onNavigate)
      view.removeEventListener('did-navigate-in-page', onNavigate)
      view.removeEventListener('page-title-updated', onTitle)
      register(tab.id, null)
    }
    // The listeners are attached to the guest for the tab's lifetime; the
    // callbacks update state through the stable register/onUpdate functions.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab.id])

  return (
    <Webview
      ref={ref}
      src={tab.entryUrl}
      partition="persist:nyx-browser"
      webpreferences="contextIsolation=yes, nodeIntegration=no, sandbox=yes"
      style={{
        width: '100%',
        height: '100%',
        border: 'none',
        background: '#fff',
        display: active ? 'flex' : 'none',
      }}
    />
  )
}

export function BrowserPanel() {
  const location = useLocation()
  const navigate = useNavigate()
  const [searchParams] = useSearchParams()
  const navState = (location.state || {}) as { url?: string }
  const initial = navState.url || searchParams.get('url') || ''
  const [initialTabs] = useState(() => restoreTabs(initial))
  const [tabs, setTabs] = useState<BrowserTab[]>(initialTabs.tabs)
  const [activeId, setActiveId] = useState(initialTabs.activeId)
  const [capture, setCapture] = useState<Capture | null>(null)
  const [captureError, setCaptureError] = useState('')
  const [copied, setCopied] = useState(false)
  const [proxyState, setProxyState] = useState<ProxyState | null>(null)
  const views = useRef<Record<string, any>>({})
  const navKey = useRef(location.key)
  const desktop = typeof window !== 'undefined' ? (window as any).nyxDesktop : undefined
  const active = tabs.find((tab) => tab.id === activeId) || tabs[0]

  // Opening the Browser tool is an explicit request to capture its traffic.
  // This runs once per mount; later navigations pass force=false so the user's
  // Pause capture choice survives.
  useEffect(() => {
    let mounted = true
    desktop?.ensureProxyCapture?.(true)
      .then((state: ProxyState) => { if (mounted && state) setProxyState(state) })
      .catch(() => {})
    return () => { mounted = false }
  }, [desktop])

  useEffect(() => {
    let mounted = true
    desktop?.getProxyState?.()
      .then((state: ProxyState) => { if (mounted) setProxyState(state) })
      .catch(() => {})
    const unsubscribe = desktop?.onProxyState?.((state: ProxyState) => {
      if (mounted) setProxyState(state)
    })
    return () => {
      mounted = false
      unsubscribe?.()
    }
  }, [desktop])

  useEffect(() => {
    try {
      sessionStorage.setItem(TAB_STORAGE_KEY, JSON.stringify({
        activeId,
        tabs: tabs.map(({ id, url, entryUrl, address, title }) => ({
          id, url, entryUrl, address, title,
        })),
      }))
    } catch {}
  }, [activeId, tabs])

  useEffect(() => {
    if (navKey.current === location.key) return
    navKey.current = location.key
    const target = normalize(navState.url || '')
    if (!target) return
    if (tabs.length >= MAX_TABS) {
      setCaptureError(`Close a tab first: the browser supports at most ${MAX_TABS} tabs.`)
      return
    }
    const tab = newTab(target)
    setTabs((current) => [...current, tab])
    setActiveId(tab.id)
  }, [location.key, navState.url, tabs.length])

  const register = useCallback((id: string, view: any) => {
    if (view) views.current[id] = view
    else delete views.current[id]
  }, [])

  const updateTab = useCallback((id: string, patch: Partial<BrowserTab>) => {
    setTabs((current) => current.map((tab) => (tab.id === id ? { ...tab, ...patch } : tab)))
  }, [])

  const addTab = useCallback((rawUrl = '') => {
    setTabs((current) => {
      if (current.length >= MAX_TABS) return current
      const tab = newTab(rawUrl)
      setActiveId(tab.id)
      return [...current, tab]
    })
  }, [])

  const closeTab = useCallback((id: string) => {
    setTabs((current) => {
      const index = current.findIndex((tab) => tab.id === id)
      const next = current.filter((tab) => tab.id !== id)
      if (next.length === 0) {
        const tab = newTab()
        setActiveId(tab.id)
        return [tab]
      }
      if (id === activeId) {
        setActiveId(next[Math.min(Math.max(index, 0), next.length - 1)].id)
      }
      return next
    })
  }, [activeId])

  const ensureCapture = useCallback(async (force = false) => {
    if (!desktop?.ensureProxyCapture) return
    try {
      const state = await desktop.ensureProxyCapture(force)
      if (state) setProxyState(state)
      if (state && state.capture === false) {
        setCaptureError('Proxy capture is still off: this page will load directly.')
      }
    } catch {
      setCaptureError('Could not enable proxy capture. The page may load directly.')
    }
  }, [desktop])

  const go = useCallback(
    async (raw: string) => {
      if (!active) return
      const target = normalize(raw)
      if (!target) return
      updateTab(active.id, { address: target, url: target === 'about:blank' ? '' : target })
      setCaptureError('')
      // Do not re-enable capture on every navigation: that made the Pause
      // capture button impossible to keep pressed while browsing.
      await ensureCapture(false)
      try {
        views.current[active.id]?.loadURL?.(target)
      } catch {
        setCaptureError('Could not navigate this tab. Reopen the browser and try again.')
      }
    },
    [active, ensureCapture, updateTab],
  )

  const back = useCallback(() => {
    if (!active) return
    try {
      const view = views.current[active.id]
      if (view?.canGoBack?.()) view.goBack()
    } catch {}
  }, [active])

  const forward = useCallback(() => {
    if (!active) return
    try {
      const view = views.current[active.id]
      if (view?.canGoForward?.()) view.goForward()
    } catch {}
  }, [active])

  const reload = useCallback(() => {
    if (!active) return
    try {
      views.current[active.id]?.reload?.()
    } catch {}
  }, [active])

  const showInProxy = useCallback(() => {
    if (!active) return
    const target = targetForHistory(active.url)
    if (!target) return
    navigate(`/workbench?tool=history&search=${encodeURIComponent(target)}`)
  }, [active, navigate])

  const captureTab = useCallback(
    async (kind: 'dom' | 'image') => {
      if (!active) return
      const view = views.current[active.id]
      if (!view) return
      setCaptureError('')
      setCopied(false)
      try {
        if (kind === 'dom') {
          const html = await view.executeJavaScript?.('document.documentElement.outerHTML')
          if (typeof html !== 'string') throw new Error('The page did not return a DOM snapshot')
          const truncated = html.length > MAX_DOM_CHARS
          setCapture({
            kind,
            value: truncated ? `${html.slice(0, MAX_DOM_CHARS)}\n\n… [truncated]` : html,
            url: active.url,
          })
          return
        }
        const image = await view.capturePage?.()
        const dataUrl = image?.toDataURL?.()
        if (!dataUrl) throw new Error('The page did not return a screenshot')
        setCapture({ kind, value: dataUrl, url: active.url })
      } catch (err: any) {
        setCaptureError(err?.message || 'Capture failed for this page.')
      }
    },
    [active],
  )

  const copyCapture = useCallback(async () => {
    if (!capture) return
    try {
      if (capture.kind === 'dom') await navigator.clipboard.writeText(capture.value)
      else {
        const response = await fetch(capture.value)
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': await response.blob() })])
      }
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1400)
    } catch {
      setCaptureError('Clipboard access was denied. Use the download action instead.')
    }
  }, [capture])

  if (!desktop) {
    return (
      <div className="flex flex-col items-center justify-center h-full text-gray-400 gap-2 p-6">
        <Globe size={36} className="text-gray-600" />
        <p className="text-sm font-medium text-gray-300">Integrated browser</p>
        <p className="text-xs text-gray-500 max-w-md text-center">
          The docked Chromium view requires the desktop shell. Launch Nyx from the Electron
          app; the web build keeps the rest of the workbench available.
        </p>
      </div>
    )
  }

  return (
    <div className="flex flex-col h-full bg-gray-950 min-h-0">
      <div className="flex items-stretch border-b border-gray-800 bg-gray-900 overflow-x-auto">
        {tabs.map((tab) => (
          <div
            key={tab.id}
            className={`group flex items-center border-r border-gray-800 min-w-0 ${
              tab.id === activeId ? 'bg-gray-950 text-gray-100' : 'text-gray-400 hover:bg-gray-800/60'
            }`}
          >
            <button
              className="flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] max-w-[180px]"
              onClick={() => setActiveId(tab.id)}
              title={tab.url || tab.title}
            >
              {tab.loading ? (
                <Loader2 className="w-3 h-3 animate-spin shrink-0 text-purple-400" />
              ) : (
                <Globe className="w-3 h-3 shrink-0" />
              )}
              <span className="truncate">{tab.title || 'New tab'}</span>
            </button>
            <button
              className="mr-1 p-0.5 rounded text-gray-600 opacity-0 group-hover:opacity-100 hover:text-red-400 hover:bg-gray-700/50"
              onClick={() => closeTab(tab.id)}
              aria-label={`Close ${tab.title || 'tab'}`}
            >
              <X className="w-3 h-3" />
            </button>
          </div>
        ))}
        <button
          className="px-2 text-gray-500 hover:text-gray-200 disabled:opacity-30"
          onClick={() => addTab()}
          disabled={tabs.length >= MAX_TABS}
          title={tabs.length >= MAX_TABS ? `Maximum ${MAX_TABS} tabs` : 'New tab'}
          aria-label="New browser tab"
        >
          <Plus className="w-3.5 h-3.5" />
        </button>
        <div className="flex-1" />
      </div>

      <div className="flex items-center gap-1 px-2 py-1 border-b border-gray-800 bg-gray-900">
        <button
          className="p-1.5 rounded hover:bg-gray-800 text-gray-400 disabled:opacity-30"
          onClick={back}
          disabled={!active?.canGoBack}
          title="Back"
        >
          <ArrowLeft className="w-3.5 h-3.5" />
        </button>
        <button
          className="p-1.5 rounded hover:bg-gray-800 text-gray-400 disabled:opacity-30"
          onClick={forward}
          disabled={!active?.canGoForward}
          title="Forward"
        >
          <ArrowRight className="w-3.5 h-3.5" />
        </button>
        <button className="p-1.5 rounded hover:bg-gray-800 text-gray-400" onClick={reload} title="Reload">
          <RotateCw className={`w-3.5 h-3.5 ${active?.loading ? 'animate-spin' : ''}`} />
        </button>
        <div className="flex items-center flex-1 min-w-0 bg-gray-950 border border-gray-700 rounded px-2">
          <Globe className="w-3 h-3 text-gray-600 shrink-0" />
          <input
            className="flex-1 min-w-0 bg-transparent text-xs font-mono text-gray-200 px-2 py-1 outline-none"
            value={active?.address || ''}
            onChange={(event) => active && updateTab(active.id, { address: event.target.value })}
            onKeyDown={(event) => {
              if (event.key === 'Enter') void go(active?.address || '')
            }}
            placeholder="target.example.com"
            spellCheck={false}
            aria-label="Browser address"
          />
          {active?.loading && <Loader2 className="w-3 h-3 animate-spin text-purple-400 shrink-0" />}
        </div>
        <button
          className="flex items-center gap-1 px-1.5 py-1 rounded text-[10px] border border-gray-700 text-gray-300 hover:bg-gray-800 disabled:opacity-40"
          onClick={showInProxy}
          disabled={!targetForHistory(active?.url || '')}
          title="Show this page in Workbench history"
        >
          <ScanSearch className="w-3 h-3" /> Proxy
        </button>
        <button
          className="p-1.5 rounded hover:bg-gray-800 text-gray-400 disabled:opacity-40"
          onClick={() => captureTab('dom')}
          disabled={!active?.url}
          title="Capture DOM snapshot"
        >
          <Code2 className="w-3.5 h-3.5" />
        </button>
        <button
          className="p-1.5 rounded hover:bg-gray-800 text-gray-400 disabled:opacity-40"
          onClick={() => captureTab('image')}
          disabled={!active?.url}
          title="Capture screenshot"
        >
          <Camera className="w-3.5 h-3.5" />
        </button>
        <button
          className="p-1.5 rounded hover:bg-gray-800 text-gray-400"
          onClick={() => desktop.launchBrowser?.()}
          title="Open the standalone browser window"
        >
          <ExternalLink className="w-3.5 h-3.5" />
        </button>
      </div>

      {captureError && (
        <div role="alert" className="px-2 py-1 text-xs text-red-300 bg-red-900/20 border-b border-red-900/40">
          {captureError}
        </div>
      )}

      <div className="relative flex-1 min-h-0 bg-white">
        {tabs.map((tab) => (
          <TabView
            key={tab.id}
            tab={tab}
            active={tab.id === activeId}
            onUpdate={updateTab}
            register={register}
          />
        ))}
        {!active?.url && (
          <div className="absolute inset-0 flex items-center justify-center bg-gray-950 text-xs text-gray-500 pointer-events-none">
            Enter a target URL to browse through Nyx.
          </div>
        )}
      </div>

      {capture && (
        <div className="flex flex-col max-h-[45%] border-t border-gray-800 bg-gray-900">
          <div className="flex items-center gap-2 px-2 py-1 border-b border-gray-800 text-[11px]">
            <span className="text-gray-300 font-medium">
              {capture.kind === 'dom' ? 'DOM snapshot' : 'Screenshot'}
            </span>
            <span className="text-gray-500 truncate flex-1">{capture.url}</span>
            <button
              className="flex items-center gap-1 px-1.5 py-0.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-800"
              onClick={copyCapture}
            >
              <Copy className="w-3 h-3" /> {copied ? 'Copied' : 'Copy'}
            </button>
            <a
              className="flex items-center gap-1 px-1.5 py-0.5 rounded border border-gray-700 text-gray-300 hover:bg-gray-800"
              href={capture.value}
              download={capture.kind === 'dom' ? 'nyx-dom.html' : 'nyx-screenshot.png'}
            >
              <Download className="w-3 h-3" /> Save
            </a>
            <button
              className="p-1 rounded text-gray-500 hover:text-gray-200 hover:bg-gray-800"
              onClick={() => setCapture(null)}
              aria-label="Close capture"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="flex-1 min-h-0 overflow-auto bg-gray-950">
            {capture.kind === 'dom' ? (
              <pre className="text-[11px] font-mono text-gray-300 p-2 whitespace-pre-wrap break-all">
                {capture.value}
              </pre>
            ) : (
              <img src={capture.value} alt={`Screenshot of ${capture.url}`} className="max-w-full mx-auto" />
            )}
          </div>
        </div>
      )}

      <div className="flex items-center gap-3 px-2 py-1 border-t border-gray-800 bg-gray-900 text-[10px] text-gray-500 font-mono">
        <span
          data-testid="browser-proxy-state"
          className={proxyState?.capture ? 'text-purple-400' : 'text-amber-400'}
          title={
            proxyState?.capture
              ? `Traffic goes through Nyx on 127.0.0.1:${proxyState.proxyPort || '…'}`
              : 'Capture is off: this page will load directly until Nyx enables the proxy'
          }
        >
          {proxyState?.capture ? 'PROXIED' : 'DIRECT'}
        </span>
        <span className="truncate flex-1">{active?.url || 'about:blank'}</span>
        <span>{tabs.length}/{MAX_TABS} tabs</span>
        <span>persist:nyx-browser</span>
      </div>
    </div>
  )
}
