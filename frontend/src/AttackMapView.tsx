import cytoscape from 'cytoscape'
import dagre from 'cytoscape-dagre'
import { useEffect, useRef, useState } from 'react'
import type { AttackMap, MapEdge, MapNode } from './api'
import {
  BOUNDARY_COLOR, GROUP_COLOR, INK, INK_2, NODE_STYLE, SURFACE,
} from './nodeStyle'

cytoscape.use(dagre)

export type Selection = { kind: 'node'; node: MapNode } | { kind: 'edge'; edge: MapEdge }

interface Props {
  map: AttackMap
  onSelect: (selection: Selection | null) => void
}

interface Tooltip { x: number; y: number; text: string }

// Node label: name, then an ATT&CK badge line (technique ids) and/or the hidden-neighbour count.
function nodeLabel(n: MapNode): string {
  const lines = [n.label]
  if (n.attack.length > 0) lines.push(`⚑ ${n.attack.map((t) => t.technique_id).join(' · ')}`)
  if (n.boundary && n.hidden_neighbors > 0) lines.push(`+${n.hidden_neighbors} hidden`)
  return lines.join('\n')
}

function tooltipText(node: MapNode | undefined, edge: MapEdge | undefined): string {
  if (node) {
    const kind = NODE_STYLE[node.type]?.name ?? node.type
    const alerts = node.alerts.length > 0 ? ` · ${node.alerts.length} Wazuh alert(s)` : ''
    return `${kind}: ${node.label}${node.seed ? ' (seed)' : ''}${alerts}`
  }
  if (edge) {
    return `${edge.relation} · ${edge.confidence}${edge.count > 1 ? ` · ×${edge.count}` : ''}`
  }
  return ''
}

const STYLESHEET: cytoscape.StylesheetJson = [
  {
    selector: 'node',
    style: {
      'background-color': 'data(color)', shape: 'data(shape)' as unknown as cytoscape.Css.NodeShape,
      width: 26, height: 26, label: 'data(label)', 'text-wrap': 'wrap',
      'text-valign': 'bottom', 'text-margin-y': 6, 'font-size': 11,
      color: INK, 'text-max-width': '140px',
      'border-width': 2, 'border-color': SURFACE, // 2px surface ring between marks
    },
  },
  { selector: 'node.seed', style: { 'border-width': 4, 'border-color': INK } },
  {
    selector: 'node.boundary',
    style: { 'border-color': INK_2, 'border-style': 'dashed', color: INK_2 },
  },
  { selector: 'node:selected', style: { 'overlay-opacity': 0.2, 'overlay-color': INK } },
  {
    selector: 'edge',
    style: {
      width: 2, 'line-color': INK_2, 'target-arrow-color': INK_2,
      'target-arrow-shape': 'triangle', 'curve-style': 'bezier', 'arrow-scale': 0.8,
      label: 'data(label)', 'font-size': 10, color: INK_2,
      'text-background-color': SURFACE, 'text-background-opacity': 1,
      'text-background-padding': '2px', 'text-rotation': 'autorotate',
    },
  },
  { selector: 'edge.inferred', style: { 'line-style': 'dashed', 'line-dash-pattern': [6, 4] } },
  { selector: 'edge:selected', style: { width: 3, 'line-color': INK, 'target-arrow-color': INK } },
]

export function AttackMapView({ map, onSelect }: Props) {
  const container = useRef<HTMLDivElement>(null)
  const [tooltip, setTooltip] = useState<Tooltip | null>(null)

  useEffect(() => {
    if (!container.current) return
    const nodes = new Map(map.nodes.map((n) => [n.id, n]))
    const edges = new Map(map.edges.map((e) => [e.id, e]))

    const cy = cytoscape({
      container: container.current,
      elements: [
        ...map.nodes.map((n) => {
          const style = NODE_STYLE[n.type]
          return {
            data: {
              id: n.id,
              label: nodeLabel(n),
              color: n.boundary ? BOUNDARY_COLOR : GROUP_COLOR[style?.group ?? 'host'],
              shape: style?.shape ?? 'ellipse',
            },
            classes: [n.seed && 'seed', n.boundary && 'boundary'].filter(Boolean).join(' '),
          }
        }),
        ...map.edges.map((e) => ({
          data: {
            id: e.id, source: e.source, target: e.target,
            label: e.count > 1 ? `${e.relation} ×${e.count}` : e.relation,
          },
          classes: e.confidence,
        })),
      ],
      layout: { name: 'dagre', rankDir: 'LR', nodeSep: 40, rankSep: 110 } as cytoscape.LayoutOptions,
      style: STYLESHEET,
    })

    cy.on('tap', 'node', (evt) => {
      const node = nodes.get(evt.target.id())
      if (node) onSelect({ kind: 'node', node })
    })
    cy.on('tap', 'edge', (evt) => {
      const edge = edges.get(evt.target.id())
      if (edge) onSelect({ kind: 'edge', edge })
    })
    cy.on('tap', (evt) => { if (evt.target === cy) onSelect(null) })
    cy.on('mouseover', 'node, edge', (evt) => {
      const id: string = evt.target.id()
      const pos = evt.renderedPosition
      setTooltip({ x: pos.x, y: pos.y, text: tooltipText(nodes.get(id), edges.get(id)) })
    })
    cy.on('mouseout', 'node, edge', () => setTooltip(null))
    return () => cy.destroy()
  }, [map, onSelect])

  return (
    <div className="relative flex-1">
      {/* Cytoscape sets its own container's `position`, so size it inside an absolute wrapper. */}
      <div className="absolute inset-0">
        <div ref={container} className="h-full w-full" aria-label="Attack map" />
      </div>
      {tooltip && (
        <div
          className="pointer-events-none absolute z-10 max-w-80 rounded bg-ink px-2 py-1 text-xs text-surface"
          style={{ left: tooltip.x + 12, top: tooltip.y + 12 }}
        >
          {tooltip.text}
        </div>
      )}
      <Legend />
    </div>
  )
}

function Legend() {
  return (
    <div className="absolute bottom-3 left-3 flex max-w-[calc(100%-24px)] flex-wrap gap-3 rounded-md border border-line bg-surface px-2.5 py-1.5 text-[11px] text-ink-2">
      {Object.values(NODE_STYLE).map((s) => (
        <span key={s.name} className="inline-flex items-center gap-1">
          <span className={`inline-block h-3 w-3 ${s.swatch}`} />
          {s.name}
        </span>
      ))}
      <span className="inline-flex items-center gap-1">
        <span className="inline-block h-3 w-3 rounded-[3px] border border-dashed border-ink-2 bg-boundary" />
        Boundary (not expanded)
      </span>
      <span className="inline-flex items-center gap-1">
        <span className="inline-block w-5 border-t-2 border-ink-2" />certain
      </span>
      <span className="inline-flex items-center gap-1">
        <span className="inline-block w-5 border-t-2 border-dashed border-ink-2" />inferred
      </span>
    </div>
  )
}
