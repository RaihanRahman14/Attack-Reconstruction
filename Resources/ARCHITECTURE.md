# Architecture & Application Outline

Status: outline v1 (10 Dec 2026). Sections marked **Decided** were agreed by the team.
Items marked *(proposal)* are suggested details to confirm during implementation.

---

## 1. Scope and operating mode — Decided

| Topic | Decision |
|---|---|
| Mode | **Offline / forensic.** Events for an incident time window are pulled and processed. No streaming. |
| OS | **Windows only** (Sysmon). |
| Hosts | **Single host required.** Data model and IDs must support multi-host; lateral movement is a stretch goal. |
| Approach | **Rule-based** correlation. No machine learning. |

## 2. Data sources and ingest — Decided

**Sysmon events (via Wazuh agent):**

| ID | Event | Used for |
|---|---|---|
| 1 | Process creation | process lineage, command lines |
| 3 | Network connection | process → IP:port |
| 8 | CreateRemoteThread | injection |
| 10 | ProcessAccess | credential access (e.g. lsass) |
| 11 | FileCreate | process → file written |
| 13 | Registry value set | persistence |
| 22 | DNS query | process → domain |

**Other sources:**

| Source | Path | Used for |
|---|---|---|
| PowerShell 4104 (Script Block Logging) | Wazuh agent | script content of LOTL activity |
| Security 4624 / 4625 | Wazuh agent | logon sessions; foundation for multi-host |
| Zeek `conn.log`, `dns.log` | separate sensor, JSON logs | network view outside the host |
| `.evtx` files | direct upload | **backup path** for hosts without an agent / pure forensics |

**Wazuh requirements (lab checklist; step-by-step in `lab/wazuh-setup-checklist.md`):**
- **Version pinned to Wazuh 4.14.x** *(proposal)*. Wazuh 5.0 (RC in Dec 2026) removes Filebeat
  from the pipeline, so the archives steps below would change, and it has no in-place upgrade from
  4.x. No Wazuh upgrades during the thesis.
- `logall_json` **enabled** in `ossec.conf` so *all* events are archived, not only alerts.
  Without it most events in an attack chain never reach storage and the map has holes.
- Archives forwarded to the **Wazuh Indexer**: `logall_json` alone is not enough — also set
  `archives: enabled: true` in `/etc/filebeat/filebeat.yml`, restart Filebeat, and create the
  `wazuh-archives-*` index pattern. The app **queries the Indexer** (OpenSearch API) by time window
  and host.
- **Alerts vs archives — Decided.** An event that triggers an alert appears in both
  `wazuh-alerts-*` and `wazuh-archives-*`. Events are ingested **only from `wazuh-archives-*`**;
  from `wazuh-alerts-*` the app reads only `rule.id`, `rule.level`, `rule.description` and
  `rule.mitre.id` (for seeds and ATT&CK tags) and joins them to the archived event by
  **host + Windows `EventRecordID`** (+ channel). Each event is stored once.
- Sysmon configuration in the lab — **Decided:** **sysmon-modular (Olaf Hartong)**, **pinned to one
  commit**; a copy lives in `lab/sysmon/` and its commit hash and file hash are reported in the
  thesis. Before evaluation the pentester checks that every scenario produces the events it needs
  (e.g. Sysmon 3, 11 are filtered by default). Gaps are closed with **small, documented include
  rules** on top of the pinned config, kept in `lab/sysmon/` with the reason for each.

**Adapters to build:** `wazuh` (Indexer query), `zeek` (JSON logs), `evtx` (python-evtx).

## 3. Normalization — Decided

- Schema: **ECS subset** (only the fields we need, ECS names).
- Model: **event + entities + relations.** Each event is normalized *and* split into nodes and edges.
- Time: **event time in UTC** is `@timestamp`; ingest time kept in `event.ingested`.
- **Raw log kept** with every normalized event.

### 3.1 Field mapping *(proposal — verify against real lab data)*

Wazuh puts Windows event fields under `data.win.eventdata.*` and usually lower-cases the first letter
(`ProcessGuid` → `data.win.eventdata.processGuid`). Check exact names on real archives before coding.

| Sysmon field (event) | ECS field |
|---|---|
| `UtcTime` | `@timestamp` |
| `EventID` | `event.code` |
| `Computer` | `host.name` |
| `ProcessGuid` (1, 3, 11, 13, 22) | `process.entity_id` |
| `ProcessId` | `process.pid` |
| `Image` | `process.executable` |
| `CommandLine` | `process.command_line` |
| `ParentProcessGuid` (1) | `process.parent.entity_id` |
| `ParentImage` / `ParentCommandLine` (1) | `process.parent.executable` / `process.parent.command_line` |
| `User` | `user.name` (+ `user.domain`) |
| `LogonId` (1) | `winlog.logon.id` *(Elastic winlog convention)* |
| `Hashes` (1) | `process.hash.sha256` (etc.) |
| `TargetFilename` (11) | `file.path` |
| `SourceIp` / `SourcePort` (3) | `source.ip` / `source.port` |
| `DestinationIp` / `DestinationPort` (3) | `destination.ip` / `destination.port` |
| `Protocol` (3) | `network.transport` |
| `QueryName` (22) | `dns.question.name` |
| `QueryResults` (22) | `dns.answers` / `dns.resolved_ip` |
| `TargetObject` (13) | `registry.path` |
| `Details` (13) | `registry.data.strings` |
| Source/Target process GUID (8, 10) | `process.entity_id` / **`am.target.process.entity_id`** |
| `GrantedAccess` (10) | **`am.access.granted`** |

| Other source | ECS field |
|---|---|
| PowerShell 4104 `ScriptBlockText` | `powershell.file.script_block_text` *(Elastic integration convention)* |
| Security 4624 `TargetLogonId`, `LogonType`, `IpAddress` | `winlog.logon.id`, `winlog.logon.type`, `source.ip` |
| Zeek `ts` | `@timestamp` |
| Zeek `uid` | `zeek.session_id` |
| Zeek `id.orig_h` / `id.orig_p` | `source.ip` / `source.port` |
| Zeek `id.resp_h` / `id.resp_p` | `destination.ip` / `destination.port` |
| Zeek `proto` | `network.transport` |
| Zeek dns `query` / `answers` | `dns.question.name` / `dns.answers` |

**Custom namespace:** fields with no ECS equivalent go under `am.*` (attack mapping), e.g.
`am.target.process.entity_id`, `am.confidence`, `am.seed`, `am.pruned`.

### 3.2 Entities and relations

Entities (node types): `process`, `file`, `ip`, `domain`, `registry_key`, `user`, `host`.

Entity IDs *(proposal)*: `<type>:<host>:<natural key>`, e.g. `process:WS01:{ProcessGuid}`,
`file:WS01:c:\users\a\appdata\x.exe` (lower-cased path), `ip:203.0.113.5`, `domain:evil.example`.
Including the host keeps the model multi-host ready.

| Event | Relation(s) produced |
|---|---|
| Sysmon 1 | `process(parent) —spawned→ process(child)`; `user —logged_on→ process` (via logon id) |
| Sysmon 3 | `process —connected_to→ ip` (edge holds ports, protocol) |
| Sysmon 22 | `process —resolved→ domain`; `domain —resolves_to→ ip` |
| Sysmon 11 | `process —wrote→ file` |
| Sysmon 13 | `process —set_value→ registry_key` |
| Sysmon 8 | `process —injected_into→ process` |
| Sysmon 10 | `process —accessed→ process` |
| File later executed | `process —executed→ file` (the process runs that file as its image; inferred, see §5). Reads with `wrote` as `A —wrote→ file ←executed— B` |

Direction convention: every relation points **from the acting process to its object**
(`wrote`, `executed`, `connected_to`, `set_value`, ...).

## 4. Seed — Decided

| Topic | Decision |
|---|---|
| Seed sources | **Sigma rule hits**, **Wazuh alerts**, **manual analyst pick** (no IOC input) |
| Sigma engine | **In-app, via SQL on the case store:** pySigma parses the rules and **pySigma-backend-sqlite** (SigmaHQ) converts them to SQLite queries, which run against the case's SQLite store (same approach as Zircolite). Works identically for the Wazuh and `.evtx` paths. pySigma itself only parses/converts rules; it has no in-memory event matcher. |
| Rule set | **Curated subset** of SigmaHQ: LOLBAS/LOLBin, PowerShell, injection, credential access — matching the chosen event IDs |
| Multiple seeds | **Auto-merge** when they land in the same graph; extra seeds shown as additional alarms (Storyline-like) |

### 4.1 Sigma execution details

- **Field names — Decided.** SigmaHQ rules use native Sysmon/Windows field names (`Image`,
  `CommandLine`, `ParentImage`, ...). The case store keeps a **flat SQLite table/view
  `sigma_events`** with one column per native field (Wazuh's lower-cased names such as
  `processGuid` restored to the original casing; `.evtx` fields used as-is), so rules run **without
  a field-mapping pipeline**, as in Zircolite. Each row keeps a reference to its normalized event so
  a hit becomes a seed directly. (Rejected: a pySigma pipeline mapping Sigma fields to ECS columns —
  more maintenance and per-field testing.)
- The items below are *(proposal — to confirm)*.
- **Logsource → table filter.** Map Sigma `logsource` (e.g. `category: process_creation`) to
  `event.code` filters (Sysmon 1, ...), so a rule only runs on matching events.
- **Known limits.** The SQLite backend does not prioritise full-text search; rules relying on it,
  and correlation/aggregation rules, are excluded from the curated subset unless tested.
- Each curated rule gets a fixture test (one matching and one non-matching event).

## 5. Correlation engine — Decided

- **Direction:** backward (root cause) **and** forward (impact) from the seed.
- **Matching:** certain **and** inferred relations, each edge labelled with confidence.
- **Limits:** max hops, time window around the seed, max nodes — **defaults in YAML, adjustable by the analyst in the UI.**
- **Algorithm:** rule-based graph traversal (BFS). No ML.
- **Direction in the demo — Decided (10 Dec 2026):** traversal ignores edge direction, because
  chains such as `A —wrote→ file ←executed— B` need mixed directions. To stop shared
  infrastructure from pulling in unrelated processes, **`ip` and `domain` nodes are not expanded**
  (leaf types in `config/pruning.yaml`): they are shown, their other neighbours are counted as
  hidden and can be expanded by the analyst. True backward/forward modes with per-relation
  direction rules are revisited after the demo.

### 5.1 Relation keys

| Relation | Key | Confidence |
|---|---|---|
| Parent → child process (1) | `ProcessGuid` ↔ `ParentProcessGuid` | certain |
| Injection / process access (8, 10) | source GUID ↔ target GUID | certain |
| Process → connection (3) | process GUID in the same event | certain |
| Process → DNS query (22) | process GUID in the same event | certain |
| Process → file written (11) | process GUID + file path | certain |
| Logon 4624 → process | host + `TargetLogonId` ↔ Sysmon 1 `LogonId`, **same boot session**; well-known system LogonIds are never linked (see §5.2) | certain |
| File written → file executed | path in 11 = `Image` of a later 1 on the same host | inferred (strong) |
| Registry persistence (13) | registry value points to a file path seen in the graph | inferred (strong) |
| Sysmon 3 ↔ Zeek conn | src/dst IP + ports + protocol + time window (±N s) | inferred (strong) |
| Domain → IP → connection | Zeek dns answer ↔ connection destination IP | inferred |
| PowerShell 4104 → process | host + PID + time → `powershell.exe` alive at that time | inferred |

### 5.2 Default limits *(proposal)* — `config/correlation.yaml`

```yaml
traversal:
  direction: both          # backward | forward | both
  max_hops: 6
  time_window: { before: 24h, after: 24h }
  max_nodes: 500
inferred_matching:
  zeek_conn_time_tolerance: 5s
  powershell_pid_time_tolerance: 2s
  file_exec_max_delay: 24h
logon_linking:
  # LogonIds are unique only within one boot: the key is host + LogonId + boot session.
  # A new boot session starts at Security 4608 (Windows starting up) or Sysmon 4 (service state change on start).
  boot_markers: ["security:4608", "sysmon:4"]
  # Shared system sessions (SYSTEM, LOCAL SERVICE, NETWORK SERVICE) would link almost every
  # process; never create logged_on edges for them.
  ignore_logon_ids: ["0x3e7", "0x3e5", "0x3e4"]
```

## 6. Noise pruning — Decided

| Technique | Behaviour |
|---|---|
| **System boundary** | Backward traversal stops at known system processes (e.g. `explorer.exe`, `services.exe`, `winlogon.exe`); shown as a boundary node, not expanded. Forward expansion from them is limited. |
| **Static allowlist** | Known-benign processes / files / domains (e.g. Windows Update, Defender `MsMpEng.exe`, Microsoft domains) are excluded. |
| **Leaf entity types** | `ip` and `domain` nodes are shown but not expanded (see §5, "Direction in the demo"), so a shared IP does not pull in every process that contacted it. |
| **Aggregation** | Repeated identical relations collapse into one edge with a count (e.g. 300 connections → `×300`); bulk files in Temp collapse into a group node. "Identical" means same source, target, relation **and edge attributes**: a connection to port 443 and one to port 8080 of the same IP stay two edges, as do two different registry values. |

- Pruned nodes are **hidden but expandable** in the UI (never deleted): a boundary or leaf node
  shows "+N hidden", and its detail panel has an *Expand* button that rebuilds the map with that
  node expanded (`expand` in the map request). Expanded nodes reset when the seed changes.
- Boundary list, leaf entity types and allowlist live in **`config/pruning.yaml`**.

```yaml
# config/pruning.yaml (proposal)
boundary_processes: [explorer.exe, services.exe, winlogon.exe, wininit.exe, smss.exe]
allowlist:
  processes: ['C:\ProgramData\Microsoft\Windows Defender\Platform\*\MsMpEng.exe']
  domains: ['*.windowsupdate.com', '*.microsoft.com']
aggregation:
  min_repeat: 5
  group_folders: ['%TEMP%', 'C:\Windows\Temp']
```

## 7. ATT&CK enrichment — Decided

- Tag sources: **Sigma rule tags** (`attack.tXXXX`), **Wazuh `rule.mitre.id`**, and **custom graph-pattern rules**.
- Labels: **technique + tactic** (enables colouring and kill-chain ordering).
- Data: **official MITRE STIX bundle, pinned version**, stored in `data/attack/`.
- Display: **badge on node**, **summary panel**, **export as ATT&CK Navigator layer (JSON)**.

```yaml
# config/attack_patterns.yaml (proposal) — patterns over the graph, not single events
- id: persistence-run-key-new-file
  technique: T1547.001
  when: registry_key.path matches '*\CurrentVersion\Run*' AND value points to a file WRITTEN in this graph
- id: lsass-access
  technique: T1003.001
  when: process ACCESSED process where target.executable endswith '\lsass.exe'
- id: office-spawns-shell
  technique: T1059
  when: process(winword.exe|excel.exe|powerpnt.exe) SPAWNED process(cmd.exe|powershell.exe|wscript.exe|mshta.exe)
```

## 8. Storage — Decided

- **SQLite** for persistence; **NetworkX graph in memory** for traversal.
- Events of the incident window are **copied into the app's store** (cases are self-contained and
  reproducible even after Wazuh retention deletes the originals; required for the `.evtx` path).
- **Cases** are saved and can be **exported / imported as JSON**.

Tables *(proposal)*: `cases`, `events` (normalized ECS JSON + raw), `entities`, `edges`
(type, confidence, count, event refs), `seeds`, `annotations` (analyst marks + notes), `settings`.

Case export shape *(proposal)*:

```json
{
  "format": "attack-map/v1",
  "case": { "id": "...", "title": "...", "created": "2027-01-01T00:00:00Z", "host": ["WS01"] },
  "parameters": { "time_window": {"before": "24h", "after": "24h"}, "max_hops": 6, "max_nodes": 500 },
  "seeds": [ { "event_id": "...", "source": "sigma", "rule": "..." } ],
  "nodes": [ { "id": "process:WS01:{guid}", "type": "process", "label": "powershell.exe",
               "attack": [{"technique": "T1059.001", "tactic": "execution"}],
               "pruned": false, "annotation": {"verdict": "malicious", "note": "..."} } ],
  "edges": [ { "from": "...", "to": "...", "relation": "spawned", "confidence": "certain",
               "count": 1, "events": ["..."] } ],
  "events": [ { "ecs": { }, "raw": { } } ]
}
```

## 9. Visualisation and UI — Decided

| Topic | Decision |
|---|---|
| Views | **Attack map (graph)** + **timeline synchronised** with it (click event ↔ highlight node) |
| Layout | **Hierarchical left→right by time**, with a **toggle to ATT&CK tactic lanes** |
| Node click | **Detail panel**: ECS fields, raw log, ATT&CK tags, confidence, source |
| Interactions | **Expand/collapse** (incl. pruned nodes), **analyst marking** (malicious / benign / needs review) **+ notes** saved in the case, **filter & search** (e.g. only ATT&CK-tagged nodes, hide inferred edges) |
| Edge style | certain = solid, inferred = dashed; aggregated edges show `×N` |
| Export | **PNG / SVG image** ("attack diagram"). No PDF/HTML report. |

## 10. Tech stack and architecture — Decided

| Layer | Choice |
|---|---|
| Form | Local web app (backend + browser UI) |
| Backend | Python + FastAPI; pySigma + pySigma-backend-sqlite, python-evtx, NetworkX |
| Frontend | React + Cytoscape.js (dagre/ELK layout, PNG export) |
| Deployment | Docker Compose |
| License | MIT (attribute SigmaHQ rules per their Detection Rule License; pySigma is LGPL) |

API sketch *(proposal)*:

| Method & path | Purpose |
|---|---|
| `POST /api/cases` | create a case: host(s), time window, source (wazuh / evtx upload / zeek files) |
| `POST /api/cases/{id}/ingest` | pull/parse events into the case store |
| `GET /api/cases/{id}/seeds` | list seed candidates (Sigma hits, Wazuh alerts) |
| `POST /api/cases/{id}/map` | build the attack map from seed(s) + parameters |
| `GET /api/cases/{id}/events?query=` | search events (manual seed pick) |
| `PATCH /api/cases/{id}/nodes/{node}` | analyst verdict / note |
| `GET /api/cases/{id}/export` | case JSON |
| `GET /api/cases/{id}/navigator` | ATT&CK Navigator layer |

## 11. Evaluation and lab — Decided

**Lab:** Windows victim (Sysmon + Wazuh agent), Windows client, **Active Directory domain controller**,
Wazuh server (manager + indexer + dashboard), Zeek sensor, Kali attacker.

**Scenarios:** **Atomic Red Team** (per technique) + **manual end-to-end scenarios** by the pentester
(e.g. phishing → execution → persistence → credential dump → exfiltration). Every run produces
**ground truth**: what was executed, when, on which host.

**Metrics:**

| Metric | Measures | RQ |
|---|---|---|
| Reconstruction precision / recall | attack events found vs. ground truth; non-attack nodes in the map | RQ1, RQ2 |
| Graph reduction ratio | effect of pruning (nodes before vs after) without losing attack events | RQ2 |
| ATT&CK coverage | executed techniques correctly tagged | RQ2 |
| Performance | time per investigation, events per second | — |
| User study + SUS | analysts' time and correctness on the same scenario; usability score | RQ3 |

**Unit of measurement — Decided.** Reconstruction precision / recall are computed at **node
(entity) level**, the unit the analyst sees on the map: ground truth lists the attack-related
entities per scenario (processes by ProcessGuid, files, registry keys, IPs, domains); a map node is a
true positive if it is in that list. **ATT&CK technique recall** (executed techniques that appear as
tags) is reported separately. Event-level labelling is not done (too costly to label every Sysmon
event by hand).

**Baseline:** manual investigation in the **Wazuh Dashboard**.

**User study design — Decided: within-subject, counterbalanced.**
- Every participant uses **both** methods (Wazuh Dashboard and the attack map).
- Two **equivalent scenarios** (A and B: similar number of steps, techniques and log sources) so a
  participant never investigates the same attack twice (avoids learning bias).
- Method order and scenario assignment are **counterbalanced** across four groups:
  Wazuh→A then Map→B, Wazuh→B then Map→A, Map→A then Wazuh→B, Map→B then Wazuh→A.
- Measured per task: time to answer, correctness against ground truth (fixed question list, e.g.
  initial process, persistence mechanism, C2 address, credential access yes/no); SUS after the
  attack-map session.
- Participants need consent; a short training on both tools before the tasks.

## 12. Team split — Decided

| Member | Modules |
|---|---|
| Security Engineer | §2 lab infra + adapters, §3 normalization, §8 storage, Docker Compose, **§6 curation of `config/pruning.yaml` content** (allowlist, boundary processes, from observed lab noise) |
| Pentester | §11 scenarios + ground truth, §7 pattern-rule validation, §4 Sigma curation (attack side), **§11 user-study logistics** (recruiting, consent, running sessions, preparing equivalent scenarios A/B) |
| Raihan (SOC) | §5 correlation, §6 pruning **logic**, §9 UI requirements + **frontend**, §11 evaluation **design and analysis** (metrics, user-study protocol, SUS) |

Decided (10 Dec 2026): to lighten Raihan's load, user-study logistics moved to the Pentester and
pruning-YAML curation moved to the Security Engineer.

## 13. Milestones

**Deadlines — Decided:** application demo **before 1 Jan 2027**; chapters 1–3 (proposal, in
English) **15 Jan 2027**; thesis defence **May–June 2027**.

| Period | Target |
|---|---|
| 10–29 Dec 2026 | **Demo: vertical slice via the Wazuh Indexer** (primary path) |
| 30 Dec 2026 – 15 Jan 2027 | Chapters 1–3 (Ch. 1 from BACKGROUND, Ch. 2 prior art + academic work, Ch. 3 from this document; demo as feasibility evidence) |
| 16 Jan – Feb 2027 | Full lab (AD, Zeek), Zeek + `.evtx` adapters, all inferred relations, full pruning, timeline |
| Mar 2027 | Complete ATT&CK enrichment, scenarios A/B, integration; **feature freeze end of March**; user-study pilot |
| Apr 2027 | Evaluation (precision/recall, reduction, performance) + user study; Chapter 4 |
| May 2027 | Chapter 5, revisions, defence preparation |

### 13.1 Demo (Dec 2026) — Decided: Wazuh path; audience: supervisor + team

Audience is the supervisor (progress check) and the team, so **working end-to-end flow matters
more than UI polish**.

Scope *(proposal)*:
- Lab: one Windows VM with Sysmon (pinned sysmon-modular) + Wazuh agent; Wazuh server with
  `logall_json` and Filebeat archives enabled.
- One Atomic Red Team chain, e.g. PowerShell download → file written → Run key (T1547.001) →
  outbound connection.
- Pipeline: `wazuh` adapter (Indexer query by host + time window) → normalize Sysmon 1/3/11/13/22 →
  case files → seed from **Wazuh alerts + manual pick** → BFS both directions (certain edges +
  file→exec inferred) → system-boundary pruning → ATT&CK from Wazuh `rule.mitre.id` →
  Cytoscape attack map with detail panel and raw log.
- **Case storage in the demo — Decided (10 Dec 2026):** the export CLI
  (`python -m app.adapters.wazuh_export`) writes a self-contained case folder (`archives.json`,
  `alerts.json`, `case.json`) that the API loads into memory. It is already reproducible and
  independent of Wazuh retention; the SQLite store (§8) moves to January. The export window is
  about **event time**: the Indexer is queried on receive time (`timestamp`) widened by
  `--margin` (default 15m) and documents are then kept by `data.win.system.systemTime`, so
  events Wazuh received late are not lost and events that only *arrived* in the window are
  left out.
- Not in the demo: SQLite store (see above), Sigma (**Decided:** deferred to January; demo seeds come from Wazuh alerts +
  manual pick — the Pentester checks that the demo chain raises Wazuh alerts), Zeek, `.evtx`,
  timeline, case export, pattern rules.

| Member | Demo tasks |
|---|---|
| Security Engineer | VM + Sysmon + Wazuh archives (week 1, critical path), read-only Indexer user, field-name check against the demo fixture, real sample export (17 Dec). The `wazuh` adapter and normalization were built on fixture data for the demo (10 Dec); the Security Engineer reviews and owns them (§12). SQLite moved to January (above). |
| Pentester | Attack chain, ground truth, check that Wazuh raises alerts with `rule.mitre.id` for it |
| Raihan | BFS + boundary pruning, FastAPI `/map`, frontend map (done on fixture data, 10 Dec); run on the real case, demo script |

Detailed, dated tasks with "done when" criteria and status: **[TASKS.md](TASKS.md)**.

Risk: Wazuh archive setup and field mapping can take a week. Mitigation: Raihan builds against a
small hand-made fixture in the Wazuh archive JSON shape; the Security Engineer exports a real
sample as soon as archives work (target: 17 Dec).
