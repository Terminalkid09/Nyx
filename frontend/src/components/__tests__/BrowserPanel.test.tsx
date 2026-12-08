import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, useLocation } from 'react-router-dom'
import { BrowserPanel } from '../Workbench/BrowserPanel'

function LocationProbe() {
  const location = useLocation()
  return <div data-testid="location">{location.pathname}{location.search}</div>
}

function renderPanel() {
  return render(
    <MemoryRouter initialEntries={['/workbench?tool=browser']}>
      <BrowserPanel />
      <LocationProbe />
    </MemoryRouter>,
  )
}

function wireWebview(container: HTMLElement) {
  const view = container.querySelector('webview') as any
  expect(view).not.toBeNull()
  view.loadURL = vi.fn()
  view.getURL = () => 'https://example.com/'
  view.getTitle = () => 'Example'
  view.canGoBack = () => false
  view.canGoForward = () => false
  view.executeJavaScript = vi.fn().mockResolvedValue('<html><body>demo</body></html>')
  view.capturePage = vi.fn().mockResolvedValue({
    toDataURL: () => 'data:image/png;base64,c2NyZWVu',
  })
  return view
}

describe('BrowserPanel', () => {
  beforeEach(() => {
    sessionStorage.clear()
    ;(window as any).nyxDesktop = {
      launchBrowser: vi.fn(),
      getProxyState: vi.fn().mockResolvedValue({ capture: true, proxyPort: 8080 }),
      ensureProxyCapture: vi.fn().mockResolvedValue({ capture: true, proxyPort: 8080 }),
      onProxyState: vi.fn(() => () => {}),
    }
  })

  afterEach(() => {
    delete (window as any).nyxDesktop
  })

  it('opens, closes and limits browser tabs', () => {
    const { container } = renderPanel()
    expect(container.querySelectorAll('webview')).toHaveLength(1)
    expect(screen.getByText('1/8 tabs')).toBeInTheDocument()

    fireEvent.click(screen.getByLabelText('New browser tab'))
    expect(container.querySelectorAll('webview')).toHaveLength(2)
    expect(screen.getByText('2/8 tabs')).toBeInTheDocument()

    fireEvent.click(screen.getAllByLabelText('Close New tab')[0])
    expect(container.querySelectorAll('webview')).toHaveLength(1)
  })

  it('navigates the active tab and opens the same page in Workbench history', async () => {
    const { container } = renderPanel()
    const view = wireWebview(container)

    const address = screen.getByLabelText('Browser address')
    fireEvent.change(address, { target: { value: 'example.com' } })
    fireEvent.keyDown(address, { key: 'Enter' })

    await waitFor(() => {
      expect(view.loadURL).toHaveBeenCalledWith('https://example.com')
    })
    expect((window as any).nyxDesktop.ensureProxyCapture).toHaveBeenCalled()
    await waitFor(() => {
      expect(screen.getByTitle('Show this page in Workbench history')).toBeEnabled()
    })

    fireEvent.click(screen.getByTitle('Show this page in Workbench history'))
    expect(screen.getByTestId('location')).toHaveTextContent(
      '/workbench?tool=history&search=example.com%2F',
    )
  })

  it('captures a DOM snapshot and a screenshot from the guest', async () => {
    const { container } = renderPanel()
    wireWebview(container)

    const address = screen.getByLabelText('Browser address')
    fireEvent.change(address, { target: { value: 'https://example.com/' } })
    fireEvent.keyDown(address, { key: 'Enter' })

    fireEvent.click(screen.getByTitle('Capture DOM snapshot'))
    expect(await screen.findByText('DOM snapshot')).toBeInTheDocument()
    expect(screen.getByText('<html><body>demo</body></html>')).toBeInTheDocument()

    fireEvent.click(screen.getByTitle('Capture screenshot'))
    const screenshot = await screen.findByAltText('Screenshot of https://example.com/')
    expect(screenshot).toHaveAttribute('src', 'data:image/png;base64,c2NyZWVu')
  })
})
