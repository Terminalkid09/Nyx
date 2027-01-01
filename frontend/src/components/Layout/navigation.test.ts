import { describe, expect, it } from 'vitest'
import { filterNavGroups, navDescriptions, navGroups } from './navigation'

describe('sidebar navigation', () => {
  it('returns every group for an empty query', () => {
    expect(filterNavGroups(navGroups, '')).toBe(navGroups)
    expect(filterNavGroups(navGroups, '   ')).toBe(navGroups)
  })

  it('filters labels case-insensitively and drops empty groups', () => {
    const groups = filterNavGroups(navGroups, 'REPORTS')
    expect(groups).toHaveLength(1)
    expect(groups[0].name).toBe('REPORTING')
    expect(groups[0].items.map((item) => item.label)).toEqual(['Reports'])
  })

  it('matches every feature that contains the query', () => {
    const labels = filterNavGroups(navGroups, 'scan').flatMap((group) =>
      group.items.map((item) => item.label),
    )
    expect(labels).toContain('Scan Jobs')
    expect(labels).toContain('Scan Policies')
    expect(labels).toContain('AutoScan & Alerts')
  })

  it('returns no groups when nothing matches', () => {
    expect(filterNavGroups(navGroups, 'definitely-not-a-feature')).toEqual([])
  })

  it('keeps routes unique', () => {
    const routes = navGroups.flatMap((group) => group.items.map((item) => item.to))
    expect(routes.every((route) => Boolean(navDescriptions[route]))).toBe(true)
    expect(new Set(routes).size).toBe(routes.length)
  })
})
