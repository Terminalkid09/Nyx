import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'

vi.mock('../../api/endpoints/workbench', () => ({
  fetchCapabilities: vi.fn().mockResolvedValue({ http2: true, curl_cffi: true }),
}))

vi.mock('../Workbench/HistoryPanel', () => ({
  HistoryPanel: () => <div>history probe</div>,
}))
vi.mock('../ProxyLog/ProxyLog', () => ({
  ProxyLog: () => <div>proxy probe</div>,
}))
vi.mock('../Repeater/Repeater', () => ({
  Repeater: () => <div>repeater probe</div>,
}))
vi.mock('../Fuzzer/Fuzzer', () => ({
  Fuzzer: () => <div>intruder probe</div>,
}))
vi.mock('../Scanner/ActiveScanner', () => ({
  ActiveScanner: () => <div>scanner probe</div>,
}))

import { Workbench } from '../Workbench/Workbench'

function wireWebview(container: HTMLElement) {
  const view = container.querySelector('webview') as any
  expect(view).not.toBeNull()
  view.loadURL = vi.fn()
  view.getURL = () => 'http://127.0.0.1:3000/'
  view.getTitle = () => 'Local app'
  view.canGoBack = () => false
  view.canGoForward = () => false
  return view
}

describe('Workbench tool persistence', () => {
  const ensureProxyCapture = vi.fn()

  beforeEach(() => {
    sessionStorage.clear()
    ensureProxyCapture.mockResolvedValue({
      capture: true,
      tlsMitm: true,
      proxyPort: 8080,
    })
    ;(window as any).nyxDesktop = {
      launchBrowser: vi.fn(),
      getProxyState: vi.fn().mockResolvedValue({ capture: true, proxyPort: 8080 }),
      ensureProxyCapture,
      onProxyState: vi.fn(() => () => {}),
    }
  })

  afterEach(() => {
    delete (window as any).nyxDesktop
  })

  it('keeps the browser webview alive across Workbench tab switches', async () => {
    const { container } = render(
      <MemoryRouter initialEntries={['/workbench?tool=browser']}>
        <Workbench />
      </MemoryRouter>,
    )

    await waitFor(() => expect(container.querySelector('webview')).not.toBeNull())
    const view = wireWebview(container)
    const address = screen.getByLabelText('Browser address')
    fireEvent.change(address, { target: { value: 'http://127.0.0.1:3000/' } })
    fireEvent.keyDown(address, { key: 'Enter' })

    await waitFor(() => expect(view.loadURL).toHaveBeenCalledWith('http://127.0.0.1:3000/'))
    expect(ensureProxyCapture).toHaveBeenCalled()

    fireEvent.click(screen.getByRole('button', { name: 'History' }))
    expect(screen.getByText('history probe')).toBeInTheDocument()
    expect(container.querySelector('webview')).toBe(view)

    fireEvent.click(screen.getByRole('button', { name: 'Browser' }))
    expect(container.querySelector('webview')).toBe(view)
    expect(screen.getByLabelText('Browser address')).toHaveValue('http://127.0.0.1:3000/')
  })
})
