import { useCallback, useEffect, useMemo, useState } from 'react'
import {
  buildMap, getConfig, listEvents,
  type AttackMap, type EventSummary, type MapConfigInfo, type MapParams,
} from './api'
import { AlertSeeds } from './AlertSeeds'
import { AttackMapView, type Selection } from './AttackMapView'
import { DetailPanel } from './DetailPanel'

const SYSMON_NAMES: Record<string, string> = {
  '1': 'Process create', '3': 'Network connect', '11': 'File create',
  '13': 'Registry set', '22': 'DNS query',
}
// Same format as backend app/config.py parse_duration.
const DURATION = /^\d+\s*[smhd]$/

function validate(params: MapParams, limits: MapConfigInfo['limits']): string | null {
  const { max_hops, max_nodes } = params
  if (!Number.isInteger(max_hops) || max_hops < 0 || max_hops > limits.max_hops) {
    return `Max hops must be a whole number from 0 to ${limits.max_hops}.`
  }
  if (!Number.isInteger(max_nodes) || max_nodes < 1 || max_nodes > limits.max_nodes) {
    return `Max nodes must be a whole number from 1 to ${limits.max_nodes}.`
  }
  for (const value of [params.window_before, params.window_after]) {
    if (!DURATION.test(value.trim())) return `Invalid duration "${value}" (use e.g. 24h, 30m, 7d).`
  }
  return null
}

export default function App() {
  const [config, setConfig] = useState<MapConfigInfo | null>(null)
  const [configError, setConfigError] = useState<string | null>(null)
  const [events, setEvents] = useState<EventSummary[] | null>(null)
  const [eventsError, setEventsError] = useState<string | null>(null)
  const [seed, setSeed] = useState<string | null>(null)
  const [params, setParams] = useState<MapParams | null>(null)
  const [map, setMap] = useState<AttackMap | null>(null)
  const [building, setBuilding] = useState(false)
  const [selection, setSelection] = useState<Selection | null>(null)
  const [mapError, setMapError] = useState<string | null>(null)
  const [onlyProcesses, setOnlyProcesses] = useState(true)
  // Hidden nodes the analyst expanded on the current seed's map; reset when the seed changes.
  const [expanded, setExpanded] = useState<string[]>([])

  useEffect(() => {
    getConfig().then(
      (c) => { setConfig(c); setParams(c.defaults) },
      (e: Error) => setConfigError(`Could not load the map settings: ${e.message}`),
    )
    listEvents().then(setEvents, (e: Error) => setEventsError(`Could not load events: ${e.message}`))
  }, [])

  const run = useCallback(async (
    seedId: string, p: MapParams, limits: MapConfigInfo['limits'], expand: string[],
  ) => {
    const invalid = validate(p, limits)
    if (invalid) {
      setMapError(invalid)
      return
    }
    setMapError(null)
    setSelection(null)
    setBuilding(true)
    try {
      setMap(await buildMap(seedId, p, expand))
      setExpanded(expand)
    } catch (e) {
      setMapError((e as Error).message)
    } finally {
      setBuilding(false)
    }
  }, [])

  const visible = useMemo(
    () => (events ?? []).filter((e) => e.seedable && (!onlyProcesses || e.code === '1')),
    [events, onlyProcesses],
  )

  const pick = (id: string) => {
    setSeed(id)
    if (params && config) void run(id, params, config.limits, [])
  }

  const expand = (nodeId: string) => {
    if (seed && params && config) void run(seed, params, config.limits, [...expanded, nodeId])
  }

  const inputClass = 'rounded border border-axis bg-surface px-1.5 py-1'

  return (
    <div className="grid h-screen grid-cols-[320px_1fr_380px] bg-surface font-sans text-ink">
      <aside className="overflow-y-auto border-r border-line bg-page p-4">
        <h1 className="mb-4 text-lg font-semibold">Attack Mapping</h1>

        <h2 className="mb-2 text-sm font-semibold">1. Pick a seed</h2>
        <h3 className="mb-1 text-xs font-semibold text-ink-2">Wazuh alerts</h3>
        <AlertSeeds selected={seed} onPick={pick} />

        <h3 className="mb-1 mt-4 text-xs font-semibold text-ink-2">Or any event (manual pick)</h3>
        <label className="mb-2 flex items-center gap-1.5 text-xs">
          <input type="checkbox" checked={onlyProcesses}
                 onChange={(e) => setOnlyProcesses(e.target.checked)} />
          process creations only
        </label>
        {events === null && !eventsError && <p className="text-xs text-ink-2">Loading events…</p>}
        {eventsError && <p className="text-xs text-critical">{eventsError}</p>}
        {events !== null && (
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr className="text-left text-ink-2">
                <th className="p-1 font-semibold">Time (UTC)</th>
                <th className="p-1 font-semibold">Event</th>
                <th className="p-1 font-semibold">Process</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((e) => (
                <tr key={e.id} onClick={() => pick(e.id)} title={e.command_line ?? e.process ?? ''}
                    className={`cursor-pointer border-t border-grid ${e.id === seed ? 'bg-selected' : 'hover:bg-hover'}`}>
                  <td className="p-1 tabular-nums">{e.timestamp.slice(11, 19)}</td>
                  <td className="p-1">{SYSMON_NAMES[e.code] ?? `ID ${e.code}`}</td>
                  <td className="p-1">{e.process?.split('\\').pop()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <h2 className="mb-2 mt-4 text-sm font-semibold">2. Limits</h2>
        {configError && <p className="text-xs text-critical">{configError}</p>}
        {!params && !configError && <p className="text-xs text-ink-2">Loading map settings…</p>}
        {params && config && (
          <form className="grid gap-2 text-xs"
                onSubmit={(e) => {
                  e.preventDefault()
                  if (seed) void run(seed, params, config.limits, expanded)
                }}>
            <label className="grid gap-0.5">Max hops
              <input type="number" min={0} max={config.limits.max_hops} value={params.max_hops}
                     className={inputClass}
                     onChange={(e) => setParams({ ...params, max_hops: Number(e.target.value) })} />
            </label>
            <label className="grid gap-0.5">Max nodes
              <input type="number" min={1} max={config.limits.max_nodes} value={params.max_nodes}
                     className={inputClass}
                     onChange={(e) => setParams({ ...params, max_nodes: Number(e.target.value) })} />
            </label>
            <label className="grid gap-0.5">Window before
              <input value={params.window_before} className={inputClass}
                     onChange={(e) => setParams({ ...params, window_before: e.target.value })} />
            </label>
            <label className="grid gap-0.5">Window after
              <input value={params.window_after} className={inputClass}
                     onChange={(e) => setParams({ ...params, window_after: e.target.value })} />
            </label>
            <p className="text-ink-2">Defaults from config/correlation.yaml.</p>
            <button type="submit" disabled={!seed || building}
                    className="cursor-pointer rounded border border-axis bg-surface px-2.5 py-1.5 disabled:cursor-default disabled:opacity-50">
              {building ? 'Building…' : 'Rebuild map'}
            </button>
          </form>
        )}
        {mapError && <p className="mt-2 text-xs text-critical">{mapError}</p>}
      </aside>

      <main className="flex min-w-0 flex-col">
        {map ? (
          <>
            <div className="border-b border-grid px-4 py-2 text-xs text-ink-2">
              {map.nodes.length} nodes · {map.edges.length} edges
              {expanded.length > 0 && (
                <>
                  {` · ${expanded.length} expanded `}
                  <button type="button" disabled={building}
                          onClick={() => seed && params && config && void run(seed, params, config.limits, [])}
                          className="cursor-pointer text-ink underline disabled:cursor-default disabled:opacity-50">
                    collapse all
                  </button>
                </>
              )}
              {map.truncated && <strong className="text-ink"> · truncated at max nodes</strong>}
            </div>
            <AttackMapView map={map} onSelect={setSelection} />
          </>
        ) : (
          <p className="m-auto text-sm text-ink-2">
            {building ? 'Building the attack map…' : 'Pick a seed event on the left to build the attack map.'}
          </p>
        )}
      </main>

      <aside className="overflow-y-auto border-l border-line bg-page p-4">
        <DetailPanel selection={selection} onExpand={expand} busy={building} />
      </aside>
    </div>
  )
}
