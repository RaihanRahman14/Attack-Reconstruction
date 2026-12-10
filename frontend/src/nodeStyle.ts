import type cytoscape from 'cytoscape'
import type { NodeType } from './api'

// Colour marks only three groups (dataviz palette slots 1-3, dark steps, validated all-pairs);
// the node type itself is carried by shape + an always-visible label, never by colour alone.
export type Group = 'process' | 'network' | 'host'
export const GROUP_COLOR: Record<Group, string> = {
  process: '#338ced', network: '#e76624', host: '#00a888',
}
export const BOUNDARY_COLOR = '#6b6b6b'
export const INK = '#efefef'
export const INK_2 = '#9c9c9c'
export const SURFACE = '#191919'

interface TypeStyle {
  group: Group
  shape: cytoscape.Css.NodeShape
  name: string
  swatch: string // Tailwind classes for the legend swatch
}

export const NODE_STYLE: Partial<Record<NodeType, TypeStyle>> = {
  process: { group: 'process', shape: 'round-rectangle', name: 'Process',
             swatch: 'bg-process rounded-[3px]' },
  ip: { group: 'network', shape: 'ellipse', name: 'IP address', swatch: 'bg-network rounded-full' },
  domain: { group: 'network', shape: 'hexagon', name: 'Domain',
            swatch: 'bg-network [clip-path:polygon(25%_0,75%_0,100%_50%,75%_100%,25%_100%,0_50%)]' },
  file: { group: 'host', shape: 'rectangle', name: 'File', swatch: 'bg-host' },
  registry_key: { group: 'host', shape: 'diamond', name: 'Registry key',
                  swatch: 'bg-host rotate-45 scale-75' },
}
