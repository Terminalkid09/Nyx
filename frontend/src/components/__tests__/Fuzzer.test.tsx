import { describe, it, expect, vi, beforeEach } from 'vitest'
import { render, cleanup, act } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { TemplatePreview } from '../Fuzzer/TemplatePreview'
import { useFuzzerStore } from '../../store/useFuzzerStore'

// SEC-04: the request template carries content controlled by the target.
// These payloads are the ones a malicious target would put in its response
// body; the preview must show them as text and never create executable DOM.

const fuzzerApi = vi.hoisted(() => ({
  createFuzzJob: vi.fn(),
  getFuzzJob: vi.fn(),
  getFuzzJobResults: vi.fn().mockResolvedValue([]),
  fetchWordlists: vi.fn(),
  previewFuzzJob: vi.fn(),
  fetchAttackTypes: vi.fn(),
  fetchProcessors: vi.fn(),
  cancelFuzzJob: vi.fn(),
}))

vi.mock('../../api/endpoints/fuzzer', () => fuzzerApi)

const XSS_IMG = `<img src=x onerror="window.__nyxXss='img'">`
const XSS_SVG = `<svg/onload="window.__nyxXss='svg'">`
const XSS_SCRIPT = `<script>window.__nyxXss='script'</script>`
const XSS_IFRAME = `</div><iframe srcdoc="<script>window.__nyxXss='iframe'</script>"></iframe>`
const XSS_ENTITY = '&lt;img src=x onerror=alert(1)&gt;'

const testWindow = window as unknown as { __nyxXss?: string }

const PAYLOADS = [
  ['image onerror', XSS_IMG],
  ['svg onload', XSS_SVG],
  ['script tag', XSS_SCRIPT],
  ['tag breakout + iframe', XSS_IFRAME],
] as const

function renderedPreview(template: string) {
  const { container } = render(<TemplatePreview template={template} />)
  return container
}

describe('TemplatePreview (SEC-04)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    delete testWindow.__nyxXss
    fuzzerApi.fetchWordlists.mockResolvedValue([])
    fuzzerApi.fetchAttackTypes.mockResolvedValue([])
    fuzzerApi.fetchProcessors.mockResolvedValue([])
    useFuzzerStore.setState({ selectedReqId: '', template: '' })
  })

  it.each(PAYLOADS)('renders a %s payload as inert text', (_name, payload) => {
    const container = renderedPreview(`POST /search HTTP/1.1\r\nHost: target\r\n\r\n${payload}`)

    // Nothing executable was created, so no handler can ever fire.
    expect(container.querySelector('img, script, svg, iframe, object, embed')).toBeNull()
    expect(testWindow.__nyxXss).toBeUndefined()
    // The operator still sees the exact bytes the target sent.
    expect(container.textContent).toBe(`POST /search HTTP/1.1\r\nHost: target\r\n\r\n${payload} `)
  })

  it('never lets a marker name become markup', () => {
    const payload = `§${XSS_IMG}§`
    const container = renderedPreview(`POST /login HTTP/1.1\r\n\r\nuser=${payload}`)

    const marks = container.querySelectorAll('mark')
    expect(marks).toHaveLength(1)
    expect(marks[0].textContent).toBe(payload)
    expect(container.querySelector('img')).toBeNull()
    expect(testWindow.__nyxXss).toBeUndefined()
  })

  it('does not decode HTML entities into tags', () => {
    const container = renderedPreview(XSS_ENTITY)

    expect(container.querySelector('img')).toBeNull()
    expect(container.textContent).toBe(`${XSS_ENTITY} `)
  })

  it('highlights every position marker while preserving the template bytes', () => {
    const template = 'GET /?q=§FUZZ§&next=§FUZZ§ HTTP/1.1\r\nHost: target'
    const container = renderedPreview(template)

    const marks = container.querySelectorAll('mark')
    expect(marks).toHaveLength(2)
    expect(marks[0].textContent).toBe('§FUZZ§')
    expect(marks[1].textContent).toBe('§FUZZ§')
    expect(container.textContent).toBe(`${template} `)
  })
})

describe('Fuzzer template preview (SEC-04)', () => {
  beforeEach(() => {
    cleanup()
    vi.clearAllMocks()
    delete testWindow.__nyxXss
    fuzzerApi.fetchWordlists.mockResolvedValue([])
    fuzzerApi.fetchAttackTypes.mockResolvedValue([])
    fuzzerApi.fetchProcessors.mockResolvedValue([])
    useFuzzerStore.setState({ selectedReqId: '', template: '' })
  })

  it('shows a hostile captured request body without executing it', async () => {
    const template = `POST /comment HTTP/1.1\r\nHost: target\r\n\r\n${XSS_IMG}`
    useFuzzerStore.setState({ selectedReqId: 'req-1', template })

    const { Fuzzer } = await import('../Fuzzer/Fuzzer')
    let view!: ReturnType<typeof render>
    // Flush the mount effects (wordlist fetches) inside act().
    await act(async () => {
      view = render(
        <MemoryRouter initialEntries={['/fuzzer']}>
          <Fuzzer />
        </MemoryRouter>
      )
    })
    const { container } = view

    // The raw body is visible in the editable textarea and in the preview.
    const textarea = container.querySelector('textarea')
    expect(textarea).not.toBeNull()
    // jsdom normalizes CRLF in textarea values, so compare line content.
    expect(textarea!.value.replace(/\r\n/g, '\n')).toBe(template.replace(/\r\n/g, '\n'))
    expect(container.textContent).toContain(XSS_IMG)

    // ...but it stays text: no injected nodes, no execution. (The only <svg>
    // in the tree is the picker's Search icon, so match payload shapes.)
    expect(container.querySelector('img, script, iframe')).toBeNull()
    expect(container.querySelector('svg[onload], svg script')).toBeNull()
    expect(testWindow.__nyxXss).toBeUndefined()
  })
})
