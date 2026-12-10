import { useEffect, useState } from 'react'
import { getEvent, type EventDetail } from './api'
import type { Selection } from './AttackMapView'
import { NODE_STYLE } from './nodeStyle'

interface DetailPanelProps {
  selection: Selection | null
  /** Rebuild the map with this hidden (boundary or leaf) node expanded. */
  onExpand: (nodeId: string) => void
  busy: boolean
}

// Detail panel: node attributes, or an edge's backing events with ECS fields and the raw log.
export function DetailPanel({ selection, onExpand, busy }: DetailPanelProps) {
  if (!selection) {
    return <p className="text-sm text-ink-2">Click a node or an edge to see its details and raw logs.</p>
  }
  if (selection.kind === 'node') {
    const { node } = selection
    return (
      <div>
        <h2 className="text-sm font-semibold">{node.label}</h2>
        <p className="mt-1 text-xs text-ink-2">
          {NODE_STYLE[node.type]?.name ?? node.type}
          {node.seed && ' · seed'}
          {node.boundary && ' · boundary (system process, not expanded)'}
        </p>
        {node.hidden_neighbors > 0 && (
          <button type="button" disabled={busy} onClick={() => onExpand(node.id)}
                  className="mt-2 cursor-pointer rounded border border-axis bg-surface px-2.5 py-1 text-xs hover:bg-hover disabled:cursor-default disabled:opacity-50">
            Expand {node.hidden_neighbors} hidden neighbour{node.hidden_neighbors > 1 ? 's' : ''}
          </button>
        )}
        {node.attack.length > 0 && (
          <section className="mt-3">
            <h3 className="text-xs font-semibold">
              ATT&CK · from {node.alerts.length} Wazuh alert(s): {node.alerts.join(', ')}
            </h3>
            <ul className="mt-1 space-y-1 text-xs">
              {node.attack.map((t) => (
                <li key={t.technique_id}>
                  <span className="font-semibold">{t.technique_id}</span> {t.technique}
                  <span className="text-ink-2"> · {t.tactics.join(', ')}</span>
                </li>
              ))}
            </ul>
          </section>
        )}
        <Fields entries={[['id', node.id], ...Object.entries(node.attrs)]} />
      </div>
    )
  }
  const { edge } = selection
  return (
    <div>
      <h2 className="text-sm font-semibold">{edge.relation}</h2>
      <p className="mt-1 text-xs text-ink-2">
        {edge.confidence === 'certain'
          ? `certain (shared unique id) · ${edge.count} occurrence${edge.count > 1 ? 's' : ''}`
          : `inferred (value / time match) · ${edge.event_ids.length} evidence events`}
      </p>
      {Object.keys(edge.attrs).length > 0 && <Fields entries={Object.entries(edge.attrs)} />}
      {edge.event_ids.map((id) => <EventBlock key={id} id={id} />)}
    </div>
  )
}

// Rendered with key={id}, so each event id gets a fresh component (no state reset needed).
function EventBlock({ id }: { id: string }) {
  const [event, setEvent] = useState<EventDetail | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let active = true
    getEvent(id).then(
      (loaded) => { if (active) setEvent(loaded) },
      (e: Error) => { if (active) setError(e.message) },
    )
    return () => { active = false }
  }, [id])

  if (error) return <p className="mt-2 text-xs text-critical">{error}</p>
  if (!event) return <p className="mt-2 text-xs text-ink-2">Loading {id}…</p>
  const ecs = Object.entries(event.ecs).filter(([, v]) => v !== null && v !== undefined)
  return (
    <section className="mt-3 border-t border-grid pt-3">
      <h3 className="text-xs font-semibold">
        Event {String(event.ecs['event.code'])} · {String(event.ecs['@timestamp'])}
      </h3>
      <Fields entries={ecs} />
      <details>
        <summary className="cursor-pointer text-xs">Raw log</summary>
        <pre className="mt-1 overflow-x-auto rounded border border-line bg-page p-2 text-[11px]">
          {JSON.stringify(event.raw, null, 2)}
        </pre>
      </details>
    </section>
  )
}

function Fields({ entries }: { entries: [string, unknown][] }) {
  return (
    <dl className="my-2 grid grid-cols-[max-content_1fr] gap-x-2 gap-y-0.5 text-xs">
      {entries.map(([name, value]) => (
        <div key={name} className="contents">
          <dt className="text-ink-2">{name}</dt>
          <dd className="break-all">{typeof value === 'string' ? value : JSON.stringify(value)}</dd>
        </div>
      ))}
    </dl>
  )
}
