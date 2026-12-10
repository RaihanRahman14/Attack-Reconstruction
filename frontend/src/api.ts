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
  max_nodes: number
  window_before: string
  window_after: string
}

/** GET /api/config: the YAML defaults and the bounds the map request accepts. */
export interface MapConfigInfo {
  defaults: MapParams
  limits: { max_hops: number; max_nodes: number }
}

const CASE_PATH = '/api/cases/demo'

/** FastAPI errors: `detail` is a string (HTTPException) or a list (request validation, 422). */
interface ErrorBody {
  detail?: string | { msg: string; loc?: (string | number)[] }[]
}

function errorMessage(body: ErrorBody, response: Response): string {
  const { detail } = body
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail) && detail.length > 0) {
    return detail.map((d) => `${d.loc?.slice(1).join('.') || 'request'}: ${d.msg}`).join('; ')
  }
  return `${response.status} ${response.statusText}`
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, init)
  if (!response.ok) {
    const body = (await response.json().catch(() => ({}))) as ErrorBody
    throw new Error(errorMessage(body, response))
  }
  return response.json() as Promise<T>
}

export const getConfig = () => request<MapConfigInfo>('/api/config')

export const listEvents = () => request<EventSummary[]>(`${CASE_PATH}/events`)

export const listSeeds = () => request<SeedList>(`${CASE_PATH}/seeds`)

export const getEvent = (id: string) =>
  request<EventDetail>(`${CASE_PATH}/events/${encodeURIComponent(id)}`)

/** `expand`: hidden (boundary or leaf) node ids the analyst chose to open up. */
export const buildMap = (seedEventId: string, params: MapParams, expand: string[] = []) =>
  request<AttackMap>(`${CASE_PATH}/map`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ seed_event_id: seedEventId, ...params, expand }),
  })
