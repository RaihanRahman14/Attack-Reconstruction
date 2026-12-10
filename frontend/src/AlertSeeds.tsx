import { useEffect, useState } from 'react'
import { listSeeds, type SeedList } from './api'

interface Props {
  selected: string | null
  onPick: (eventId: string) => void
}

// Wazuh alerts as seed candidates, most severe first. Alerts whose event is missing from the
// case are reported (never hidden silently).
export function AlertSeeds({ selected, onPick }: Props) {
  const [seeds, setSeeds] = useState<SeedList | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    listSeeds().then(setSeeds, (e: Error) => setError(e.message))
  }, [])

  if (error) return <p className="text-xs text-critical">{error}</p>
  if (!seeds) return <p className="text-xs text-ink-2">Loading alerts…</p>
  if (seeds.seeds.length === 0) return <p className="text-xs text-ink-2">No Wazuh alerts in this case.</p>

  return (
    <div>
      <ul className="space-y-1">
        {seeds.seeds.map((s) => (
          <li key={`${s.rule_id}|${s.event_id}`}>
            <button
              type="button"
              onClick={() => onPick(s.event_id)}
              className={`w-full cursor-pointer rounded border border-grid p-2 text-left text-xs ${s.event_id === selected ? 'bg-selected' : 'hover:bg-hover'}`}
            >
              <div className="flex justify-between gap-2 text-ink-2">
                <span>Rule {s.rule_id} · level {s.level}</span>
                <span className="tabular-nums">{s.timestamp?.slice(11, 19)}</span>
              </div>
              <div className="mt-0.5 font-semibold">{s.description}</div>
              {s.attack.length > 0 && (
                <div className="mt-0.5 text-ink-2">⚑ {s.attack.map((t) => t.technique_id).join(' · ')}</div>
              )}
            </button>
          </li>
        ))}
      </ul>
      {seeds.unmatched.length > 0 && (
        <p className="mt-2 text-xs text-ink-2"
           title={seeds.unmatched.map((u) => `${u.rule_id}: ${u.description}`).join('\n')}>
          ⚠ {seeds.unmatched.length} alert(s) have no archived event in this case (hover for details).
        </p>
      )}
    </div>
  )
}
