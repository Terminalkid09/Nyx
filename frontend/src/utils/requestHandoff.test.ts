import { describe, expect, it } from 'vitest'
import {
  abTestState,
  headerLines,
  intruderState,
  repeaterState,
  scannerState,
  sequencerState,
  verifierState,
} from './requestHandoff'

const seed = {
  method: 'post',
  url: 'http://127.0.0.1:8099/product?id=1',
  headers: { Host: '127.0.0.1:8099', 'Content-Type': 'application/json' },
  body: '{"q":"x"}',
  requestId: 'req-1',
  requestSessionId: 'session-1',
  parentId: 'parent-1',
  findingId: 'finding-1',
}

describe('requestHandoff', () => {
  it('normalises header objects and CRLF text', () => {
    expect(headerLines(seed.headers)).toBe('Host: 127.0.0.1:8099\nContent-Type: application/json')
    expect(headerLines('A: 1\r\nB: 2')).toBe('A: 1\nB: 2')
    expect(headerLines(undefined)).toBe('')
  })

  it('carries the request identity into Repeater', () => {
    expect(repeaterState(seed)).toEqual({
      url: seed.url,
      method: 'POST',
      headers: 'Host: 127.0.0.1:8099\nContent-Type: application/json',
      body: '{"q":"x"}',
      parentId: 'parent-1',
    })
  })

  it('carries linked request and session into Scanner and Intruder', () => {
    expect(scannerState(seed)).toMatchObject({
      request_id: 'req-1',
      request_session_id: 'session-1',
      method: 'POST',
    })
    expect(intruderState(seed)).toMatchObject({
      request_id: 'req-1',
      host: '127.0.0.1:8099',
      path: '/product?id=1',
      method: 'POST',
    })
  })

  it('fills standalone verification tools with the same request', () => {
    for (const state of [verifierState(seed), abTestState(seed)]) {
      expect(state.url).toBe(seed.url)
      expect(state.method).toBe('POST')
      expect(state.body).toBe('{"q":"x"}')
      expect(state.headers).toContain('Host: 127.0.0.1:8099')
    }
    expect(verifierState(seed).finding_id).toBe('finding-1')
  })

  it('keeps the session for Sequencer capture', () => {
    expect(sequencerState(seed).request_session_id).toBe('session-1')
  })
})
