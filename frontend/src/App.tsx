import { useCallback, useEffect, useMemo, useState } from 'react'
import { buildMap, listEvents, type AttackMap, type EventSummary, type MapParams } from './api'
import { AlertSeeds } from './AlertSeeds'
import { AttackMapView, type Selection } from './AttackMapView'
import { DetailPanel } from './DetailPanel'

const SYSMON_NAMES: Record<string, string> = {
  '1': 'Process create', '3': 'Network connect', '11': 'File create',
  '13': 'Registry set', '22': 'DNS query',
}
const DURATION = /^\d+\s*[smhd]$/

function validate(params: MapParams): string | null {
  if (!Number.isInteger(params.max_hops) || params.max_hops < 0) return 'Max hops must be 0 or more.'
  for (const value of [params.window_before, params.window_after]) {
    if (!DURATION.test(value.trim())) return `Invalid duration "${value}" (use e.g. 24h, 30m, 7d).`
  }
  return null
}

export default function App() {
  const [events, setEvents] = useState<EventSummary[] | null>(null)
  const [seed, setSeed] = useState<string | null>(null)
  const [params, setParams] = useState<MapParams>({ max_hops: 6, window_before: '24h', window_after: '24h' })
  const [map, setMap] = useState<AttackMap | null>(null)
  const [building, setBuilding] = useState(false)
  const [selection, setSelection] = useState<Selection | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [onlyProcesses, setOnlyProcesses] = useState(true)

  useEffect(() => {
    listEvents().then(setEvents, (e: Error) => setError(e.message))
  }, [])

  const run = useCallback(async (seedId: string, p: MapParams) => {
    const invalid = validate(p)
    if (invalid) {
      setError(invalid)
      return
    }
    setError(null)
    setSelection(null)
    setBuilding(true)
    try {
      setMap(await buildMap(seedId, p))
    } catch (e) {
      setError((e as Error).message)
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
    void run(id, params)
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
        {events === null && !error && <p className="text-xs text-ink-2">Loading events…</p>}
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
        <form className="grid gap-2 text-xs"
              onSubmit={(e) => { e.preventDefault(); if (seed) void run(seed, params) }}>
          <label className="grid gap-0.5">Max hops
            <input type="number" min={0} value={params.max_hops} className={inputClass}
                   onChange={(e) => setParams({ ...params, max_hops: Number(e.target.value) })} />
          </label>
          <label className="grid gap-0.5">Window before
            <input value={params.window_before} className={inputClass}
                   onChange={(e) => setParams({ ...params, window_before: e.target.value })} />
          </label>
          <label className="grid gap-0.5">Window after
            <input value={params.window_after} className={inputClass}
                   onChange={(e) => setParams({ ...params, window_after: e.target.value })} />
          </label>
          <button type="submit" disabled={!seed || building}
                  className="cursor-pointer rounded border border-axis bg-surface px-2.5 py-1.5 disabled:cursor-default disabled:opacity-50">
            {building ? 'Building…' : 'Rebuild map'}
          </button>
        </form>
        {error && <p className="mt-2 text-xs text-critical">{error}</p>}
      </aside>

      <main className="flex min-w-0 flex-col">
        {map ? (
          <>
            <div className="border-b border-grid px-4 py-2 text-xs text-ink-2">
              {map.nodes.length} nodes · {map.edges.length} edges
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
        <DetailPanel selection={selection} />
      </aside>
    </div>
  )
}
