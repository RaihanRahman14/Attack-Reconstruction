# Attack Mapping — Frontend

The analyst UI for Attack Reconstruction: pick a seed, read the attack map, check the evidence.
See the [project README](../README.md) for what the tool does and how to run the backend.

Stack: React 19, TypeScript (strict), Vite 8, Tailwind CSS v4, Cytoscape.js with the dagre
layout, oxlint.

## Scripts

| Command | What it does |
|---|---|
| `npm install` | Install dependencies (Node.js 20.19+ or 22.12+) |
| `npm run dev` | Dev server on http://localhost:5173; `/api` is forwarded to the backend on `127.0.0.1:8000` ([vite.config.ts](vite.config.ts)) |
| `npm run build` | Type-check (`tsc -b`) and build to `dist/` |
| `npm run lint` | oxlint |

The backend must be running for the UI to load data. Usually you start both from the repository
root with `python run.py` (see the [project README](../README.md#getting-started)).

## Source layout

| File | Role |
|---|---|
| [src/App.tsx](src/App.tsx) | Page layout; seed pick, map limits form, map state, expanded hidden nodes |
| [src/AlertSeeds.tsx](src/AlertSeeds.tsx) | Wazuh alert seed cards and the unmatched-alert warning |
| [src/AttackMapView.tsx](src/AttackMapView.tsx) | Cytoscape graph: layout, node/edge styles, labels, tooltip, legend, selection |
| [src/DetailPanel.tsx](src/DetailPanel.tsx) | Node or edge details: ATT&CK tags, attributes, *Expand* button, evidence events with ECS fields and raw log |
| [src/nodeStyle.ts](src/nodeStyle.ts) | Shape, colour group and legend swatch per entity type |
| [src/api.ts](src/api.ts) | Types and calls for the backend API; turns FastAPI error bodies into readable messages |
| [src/index.css](src/index.css) | Tailwind theme tokens (dark theme) |

## Conventions

- **Dark theme first**, styled with Tailwind utility classes and the tokens in `index.css`
  (`bg-surface`, `text-ink`, `text-ink-2`, ...). Inline styles only for values computed at
  runtime.
- **Colour is never the only cue.** Colour marks three groups (process, network, host
  artefact); the entity type is carried by node shape and an always-visible label. The palette
  was checked for colour-vision deficiency against the dark surface; re-check it if you change
  `GROUP_COLOR` in `nodeStyle.ts` (the same colours are also defined in `index.css`).
- **Edges:** solid = certain, dashed = inferred; `×N` = aggregated repeats.
- **Map defaults are not hard-coded**: they come from `GET /api/config`, i.e.
  `config/correlation.yaml`.
- Every data load has a loading and an error state; form values are validated before a request.
- Functional components and hooks only; no `any`.
