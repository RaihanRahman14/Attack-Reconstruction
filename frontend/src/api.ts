// Types and calls for the backend API (backend/app/api/main.py).

export type NodeType = 'process' | 'file' | 'ip' | 'domain' | 'registry_key' | 'user' | 'host'

export interface AttackTag {
  technique_id: string
  technique: string
  tactics: string[]
}

export interface AlertSeed {
  event_id: string
  rule_id: string
  level: number
  description: string
  timestamp: string | null
  attack: AttackTag[]
}

export interface SeedList {
  seeds: AlertSeed[]
  unmatched: AlertSeed[]
}

export interface MapNode {
  id: string
  type: NodeType
  label: string
  attrs: Record<string, unknown>
  seed: boolean
  boundary: boolean
  hidden_neighbors: number
  attack: AttackTag[]
  alerts: string[]
}

export interface MapEdge {
  id: string
  source: string
  target: string
  relation: string
  confidence: 'certain' | 'inferred'
  count: number
  event_ids: string[]
  attrs: Record<string, unknown>
}

export interface AttackMap {
  seed: string
  nodes: MapNode[]
  edges: MapEdge[]
  truncated: boolean
}

export interface EventSummary {
  id: string
  timestamp: string
  code: string
  host: string
  process: string | null
  command_line: string | null
  seedable: boolean
}

export interface EventDetail {
  id: string
  ecs: Record<string, unknown>
  raw: unknown
}

export interface MapParams {
  max_hops: number
  window_before: string
  window_after: string
}

const CASE = 'demo'

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api/cases/${CASE}${path}`, init)
  if (!response.ok) {
    const body = await response.json().catch(() => ({}))
    throw new Error(body.detail ?? `${response.status} ${response.statusText}`)
  }
  return response.json() as Promise<T>
}

export const listEvents = () => request<EventSummary[]>('/events')

export const listSeeds = () => request<SeedList>('/seeds')

export const getEvent = (id: string) =>
  request<EventDetail>(`/events/${encodeURIComponent(id)}`)

export const buildMap = (seedEventId: string, params: MapParams) =>
  request<AttackMap>('/map', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ seed_event_id: seedEventId, ...params }),
  })
