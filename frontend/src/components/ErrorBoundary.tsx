import { Component, ReactNode } from 'react'

interface Props { children: ReactNode }
interface State { hasError: boolean; error: Error | null; copied: boolean }

/**
 * Route-level crash barrier.
 *
 * A white screen with a raw stack trace is the worst possible failure mode for
 * a testing tool: the operator loses the session context and has no action to
 * take. This renders a readable card instead, keeps the stack available for
 * bug reports, and offers a reload that does not lose the backend session.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { hasError: false, error: null, copied: false }

  static getDerivedStateFromError(error: Error): State {
    return { hasError: true, error, copied: false }
  }

  componentDidCatch(error: Error, info: { componentStack?: string | null }) {
    // The operator can copy this from the card; keeping it in the console too
    // makes the failure visible to anyone with DevTools already open.
    console.error('[Nyx] UI crash:', error, info.componentStack)
  }

  handleReset = () => this.setState({ hasError: false, error: null, copied: false })

  handleReload = () => window.location.reload()

  handleCopy = async () => {
    const { error } = this.state
    const detail = `${error?.name || 'Error'}: ${error?.message || 'Unknown error'}\n\n${error?.stack || ''}`
    try {
      await navigator.clipboard.writeText(detail)
      this.setState({ copied: true })
      window.setTimeout(() => this.setState({ copied: false }), 1500)
    } catch {
      // Clipboard can be unavailable in a sandboxed renderer; the details
      // element below always exposes the text for manual selection.
    }
  }

  render() {
    if (!this.state.hasError) return this.props.children

    const { error, copied } = this.state
    return (
      <div
        role="alert"
        aria-live="assertive"
        className="flex items-center justify-center h-full min-h-[320px] p-6"
      >
        <div className="w-full max-w-xl rounded-xl border border-red-800/60 bg-red-950/20 p-6">
          <div className="flex items-start gap-3 mb-3">
            <div className="w-9 h-9 rounded-lg bg-red-500/15 text-red-400 flex items-center justify-center text-lg shrink-0">
              !
            </div>
            <div>
              <h2 className="text-base font-semibold text-red-300">This page hit an unexpected error</h2>
              <p className="text-xs text-gray-400 mt-1">
                The rest of Nyx is still running. Reload the interface to continue; captured traffic and findings are safe.
              </p>
            </div>
          </div>

          <p className="text-sm text-red-200/90 bg-red-950/40 border border-red-900/50 rounded-lg px-3 py-2 font-mono break-words mb-3">
            {error?.message || 'Unknown error'}
          </p>

          <details className="mb-4 group">
            <summary className="cursor-pointer text-xs text-gray-500 hover:text-gray-300 select-none">
              Technical details
            </summary>
            <pre className="mt-2 max-h-48 overflow-auto text-[11px] leading-relaxed text-gray-400 bg-gray-950 border border-gray-800 rounded-lg p-3 font-mono whitespace-pre-wrap">
              {error?.stack || `${error?.name || 'Error'}: ${error?.message || ''}`}
            </pre>
          </details>

          <div className="flex flex-wrap gap-2">
            <button
              onClick={this.handleReload}
              className="px-4 py-2 rounded-lg bg-purple-600 hover:bg-purple-700 text-white text-sm font-medium transition-colors focus:outline-none focus:ring-2 focus:ring-purple-500"
            >
              Reload UI
            </button>
            <button
              onClick={this.handleReset}
              className="px-4 py-2 rounded-lg border border-gray-700 bg-gray-900 hover:bg-gray-800 text-gray-200 text-sm transition-colors"
            >
              Try this page again
            </button>
            <button
              onClick={this.handleCopy}
              className="px-4 py-2 rounded-lg border border-gray-700 bg-transparent hover:bg-gray-900 text-gray-400 text-sm transition-colors"
            >
              {copied ? 'Copied' : 'Copy details'}
            </button>
          </div>
        </div>
      </div>
    )
  }
}
