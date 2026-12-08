import { apiClient } from '../client'

export interface WordlistEntry {
  id: string
  path: string
  name: string
  category: string
  description: string
  tags: string[]
  source: string
  license: string
  attribution: string
  lines: number
  size_bytes: number
  sha256: string
  encoding: string
  has_duplicates: boolean
  duplicate_lines: number
  bundled: boolean
  read_only: boolean
}

export interface WordlistPreview {
  id: string
  name: string
  lines: number
  preview: { line: number; value: string }[]
}

let catalogCache: WordlistEntry[] | null = null
let catalogRequest: Promise<WordlistEntry[]> | null = null

export async function fetchWordlistCatalog(force = false): Promise<WordlistEntry[]> {
  if (!force && catalogCache) return catalogCache
  if (!force && catalogRequest) return catalogRequest
  catalogRequest = apiClient
    .get<{ items: WordlistEntry[] }>('/api/wordlists/')
    .then(({ data }) => {
      const items = data.items || []
      catalogCache = items
      return items
    })
    .finally(() => {
      catalogRequest = null
    })
  return catalogRequest
}

export function invalidateWordlistCatalog(): void {
  catalogCache = null
}

export async function uploadWordlist(name: string, content: string): Promise<WordlistEntry> {
  const { data } = await apiClient.post<WordlistEntry>('/api/wordlists/upload', { name, content })
  invalidateWordlistCatalog()
  return data
}

export async function previewWordlist(path: string, limit = 100): Promise<WordlistPreview> {
  const { data } = await apiClient.get<WordlistPreview>('/api/wordlists/preview', {
    params: { path, limit },
  })
  return data
}

export async function composeWordlists(paths: string[], dedupe = true) {
  const { data } = await apiClient.post('/api/wordlists/compose', { paths, dedupe })
  return data
}

export async function estimateWordlistRequests(
  paths: string[],
  positions: number,
  attackType: string,
  encoders = 1,
) {
  const { data } = await apiClient.post('/api/wordlists/estimate', {
    paths,
    positions,
    attack_type: attackType,
    encoders,
  })
  return data
}
