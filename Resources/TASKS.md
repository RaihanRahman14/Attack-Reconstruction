# Team Tasks

Who does what, by when, and when a task counts as done. Last updated: **10 Dec 2026**.

- **Decided dates:** real lab sample exported **17 Dec 2026**; application demo **before
  1 Jan 2027**; chapters 1–3 **15 Jan 2027**; defence **May–June 2027**.
- Dates marked *(proposed)* are not agreed yet: confirm or change them at the next team meeting.
- Module ownership: [ARCHITECTURE.md §12](ARCHITECTURE.md#12-team-split--decided). Milestones:
  [§13](ARCHITECTURE.md#13-milestones).

## How to use this file

1. Find your tasks by ID: `SE-` Security Engineer, `PT-` Pentester, `RA-` Raihan (SOC),
   `ALL-` whole team.
2. When you start, finish or get stuck on a task, change its **Status** in the overview table:
   `todo` → `in progress` → `done`, or `blocked` (add one line under the task saying why).
3. Commit the change with a short message, e.g. `tasks: SE-1 done`.
4. Never put passwords, API keys or exported case files in this file or anywhere in git.

---

## Demo: the critical path

Each step needs the one before it. A delay early in the chain delays the demo.

```
SE-1 lab ready ─► PT-3 run attack chain ─► SE-4 export real case (17 Dec) ─► RA-3 app on real case
     │                    │                                                        │
SE-2 indexer user    PT-4 alerts check                                     ALL-1 rehearsal ─► ALL-2 demo
SE-3 field check
```

## Overview

| ID | Task | Owner | Due | Depends on | Status |
|---|---|---|---|---|---|
| SE-1 | Lab: Windows VM + Sysmon + Wazuh with archives | Security Engineer | Mon 14 Dec *(proposed)* | — | todo |
| SE-2 | Read-only Indexer user, API reachable from a dev machine | Security Engineer | Mon 14 Dec *(proposed)* | SE-1 | todo |
| SE-3 | Check real field names against the demo fixture | Security Engineer | Wed 16 Dec *(proposed)* | SE-1 | todo |
| SE-4 | Export the real demo case | Security Engineer | **Thu 17 Dec** | SE-2, PT-3 | todo |
| SE-5 | Review the adapter and normalization code you own | Security Engineer | Fri 15 Jan *(proposed)* | — | todo |
| PT-1 | Write the demo attack scenario | Pentester | Mon 14 Dec *(proposed)* | — | todo |
| PT-2 | Ground truth for the demo chain | Pentester | Wed 16 Dec *(proposed)* | PT-3 | todo |
| PT-3 | Run the attack chain in the lab | Pentester | Wed 16 Dec *(proposed)* | SE-1, PT-1 | todo |
| PT-4 | Check that Wazuh raises alerts with ATT&CK ids | Pentester | Wed 16 Dec *(proposed)* | PT-3 | todo |
| RA-1 | Fix: tooltip stays visible after the map is rebuilt | Raihan | Mon 14 Dec *(proposed)* | — | todo |
| RA-2 | Speed check with a large synthetic case | Raihan | Wed 16 Dec *(proposed)* | — | todo |
| RA-3 | Run the app on the real case and fix what differs | Raihan | Tue 22 Dec *(proposed)* | SE-3, SE-4, PT-4 | todo |
| RA-4 | Demo script (5–10 minute walkthrough) | Raihan | Thu 24 Dec *(proposed)* | RA-3 | todo |
| ALL-1 | Demo rehearsal | Whole team | Tue 29 Dec *(proposed)* | RA-4 | todo |
| ALL-2 | Demo to the supervisor | Whole team | **before 1 Jan 2027** | ALL-1 | todo |
| ALL-3 | Agree who writes which part of chapters 1–3 | Whole team | Fri 18 Dec *(proposed)* | — | todo |
| ALL-4 | Agree the copyright holder line for the MIT `LICENSE` | Whole team | before the demo | — | todo |

---

## Already done (do not rebuild)

Built and tested on a hand-made demo case (10 Dec 2026), see the [README](../README.md):

- Wazuh Indexer adapter and export CLI (`backend/app/adapters/`)
- Normalization of Sysmon 1/3/11/13/22 to ECS + graph entities (`backend/app/normalize/`)
- Correlation (BFS, certain/inferred edges), pruning (system boundary, leaf entity types,
  aggregation, Expand), ATT&CK tags from Wazuh alerts
- API and attack-map UI; one-command start: `python run.py setup`, `python run.py`,
  `python run.py stop`

What is **not** proven yet: that all of this works on **real** Wazuh data. That is what the demo
tasks below are for.

---

## Security Engineer

### SE-1 Lab: Windows VM + Sysmon + Wazuh with archives
**Due:** Mon 14 Dec *(proposed)*

- **Goal:** raw Sysmon events from one Windows VM are searchable in `wazuh-archives-*`.
- **Steps:** [lab/wazuh-setup-checklist.md](../lab/wazuh-setup-checklist.md) sections 0–3 (pin
  versions, NTP, Sysmon with the pinned sysmon-modular config, Wazuh agent, `logall_json`,
  Filebeat archives, index pattern, retention). Write the actual versions, hostname and config
  hash into the blanks of the checklist.
- **Done when:** Discover → `wazuh-archives-*` shows Sysmon events 1, 3, 11, 13 and 22 from the
  VM, and the checklist blanks are filled in and committed.

### SE-2 Read-only Indexer user
**Due:** Mon 14 Dec *(proposed)*

- **Goal:** the export CLI can read the archives without admin rights.
- **Steps:** checklist 3.6–3.7: a user/role with **read only** on `wazuh-archives-*` and
  `wazuh-alerts-*`; note the Indexer host/port and where its root CA file is.
- **Done when:** from a dev machine, `https://<indexer>:9200` answers with that user.
- **Note:** the export CLI reads the connection from environment variables (`WAZUH_INDEXER_URL`,
  `_USER`, `_PASSWORD`, `_CA`); it does not read a `.env` file by itself. Share the password
  with the team privately (in person or a password manager), never in git or a group chat.

### SE-3 Check real field names against the demo fixture
**Due:** Wed 16 Dec *(proposed)*

- **Goal:** find out early where real Wazuh documents differ from what the app expects.
- **Steps:** checklist section 4. For one real archived event of each Sysmon ID (1, 3, 11, 13,
  22), compare the field names and value formats with
  [the demo fixture](../backend/tests/fixtures/wazuh/demo_chain.json). Pay attention to:
  - first-letter case of field names (e.g. `processGuid` vs `ProcessGuid`);
  - backslashes in paths (the fixture assumes Wazuh doubles them: the value reads
    `C:\\Windows\\System32` instead of `C:\Windows\System32`);
  - time formats of `data.win.system.systemTime` and `data.win.eventdata.utcTime`;
  - the format of `queryResults` (DNS) and `hashes`.
- **Done when:** the differences (or "none") are written under checklist section 4 and Raihan
  has been told.

### SE-4 Export the real demo case
**Due:** **Thu 17 Dec** (decided)

- **Goal:** a real case folder the app can open.
- **Steps:** after PT-3, run the export for the chain's time window, using the start/end UTC
  times from the Pentester (checklist section 6):
  `python -m app.adapters.wazuh_export --host <host> --start <UTC> --end <UTC> --out ../cases/<name>`
  (from `backend/`, with `.venv`). Raise `--margin` if the VM was paused during the attack.
- **Done when:** `python run.py --case cases/<name>` opens the case, and the folder has been
  shared with Raihan **privately** (team drive, not git: it contains real host logs).

### SE-5 Review the adapter and normalization code you own
**Due:** Fri 15 Jan *(proposed)*

- **Goal:** you own these modules (§12) even though they were built for the demo first; you
  should be able to explain and change them.
- **Steps:** read `backend/app/adapters/wazuh.py`, `wazuh_export.py` and
  `backend/app/normalize/wazuh_event.py` with their tests; note questions or changes.
- **Done when:** questions are answered and any changes are agreed with Raihan.

---

## Pentester

### PT-1 Write the demo attack scenario
**Due:** Mon 14 Dec *(proposed)*

- **Goal:** a short, repeatable attack chain that produces the events the demo needs.
- **Chain** (ARCHITECTURE §13.1): PowerShell download → file written → Run-key persistence →
  outbound connection; Atomic Red Team tests where possible (e.g. T1059.001, T1105, T1547.001).
- **Steps:** write `lab/scenarios/demo-chain.md` with: each step's exact command, the ATT&CK
  technique, the Sysmon events you expect (1, 3, 11, 13, 22), and how to undo it on the VM.
- **Done when:** the file is committed and someone else could run the chain from it.

### PT-2 Ground truth for the demo chain
**Due:** Wed 16 Dec *(proposed)*

- **Goal:** the reference list the evaluation compares the attack map against (ARCHITECTURE §11:
  ground truth is per **entity**, not per event).
- **Steps:** in `lab/scenarios/demo-chain.md`, add a table of every attack-related entity:
  processes (image path, and ProcessGuid after the run), files, registry keys, IPs, domains, and
  the techniques executed. Also record the host and the start/end time of the run in UTC.
- **Done when:** the table is complete for the run that SE-4 exported.

### PT-3 Run the attack chain in the lab
**Due:** Wed 16 Dec *(proposed)*

- **Steps:** run PT-1 on the lab VM; write down the start and end time in **UTC** and give them
  to the Security Engineer for SE-4.
- **Done when:** every step of the chain is visible in `wazuh-archives-*` (checklist section 5).
  If a step is missing, agree a small include rule for the Sysmon config with the Security
  Engineer and run the chain again.

### PT-4 Check that Wazuh raises alerts with ATT&CK ids
**Due:** Wed 16 Dec *(proposed)*

- **Goal:** the demo starts from real Wazuh alerts.
- **Steps:** for each step of the chain, check `wazuh-alerts-*` for an alert and its
  `rule.mitre.id`; list rule id, level, description and technique per step.
- **Done when:** at least one step raises an alert with `rule.mitre.id`, and the list is in
  `lab/scenarios/demo-chain.md`. The real rule ids replace the placeholder rules `9001xx` in the
  demo data.

---

## Raihan (SOC)

### RA-1 Fix: tooltip stays visible after the map is rebuilt
**Due:** Mon 14 Dec *(proposed)*. After *Expand* or *Rebuild map*, the hover tooltip of a node
that no longer exists stays on screen. **Done when:** it disappears whenever the map is redrawn.

### RA-2 Speed check with a large synthetic case
**Due:** Wed 16 Dec *(proposed)*. A real incident window can hold thousands of events; the demo
case has 13. Generate a large case and time loading and map building. **Done when:** times are
recorded and anything too slow for a live demo is fixed or noted.

### RA-3 Run the app on the real case and fix what differs
**Due:** Tue 22 Dec *(proposed)*. Open SE-4's case, compare the map with PT-2's ground truth, fix
normalization gaps found by SE-3, and replace the placeholder alerts. Copy a small, anonymised
slice of the real data into the test fixtures. **Done when:** the real chain appears on the map
with its alerts, and all tests pass.

### RA-4 Demo script
**Due:** Thu 24 Dec *(proposed)*. A 5–10 minute walkthrough for the supervisor: the problem,
seed alert → map → evidence in the raw log → Expand → limitations and next steps. **Done when:**
the script is written and the app runs it on the real case without surprises.

---

## Whole team

- **ALL-1 Rehearsal**, Tue 29 Dec *(proposed)*: run the demo script once end to end, on the
  machine that will be used for the demo.
- **ALL-2 Demo to the supervisor**, **before 1 Jan 2027**: agree the date with the supervisor.
- **ALL-3 Chapters 1–3 split**, Fri 18 Dec *(proposed)*: who drafts which part (chapter 1 builds
  on [BACKGROUND.md](BACKGROUND.md), chapter 3 on [ARCHITECTURE.md](ARCHITECTURE.md)); check the
  BINUS rules on individual contribution in group theses at the same time.
- **ALL-4 License**, before the demo: agree the copyright holder line (e.g. the three names and
  the year) so the MIT `LICENSE` file can be added.

---

## After the demo (January – March 2027, from ARCHITECTURE §12–13)

Not scheduled yet; listed so everyone sees what comes next.

| Owner | Work |
|---|---|
| Security Engineer | SQLite case store; full lab (Active Directory, Zeek sensor); Zeek and `.evtx` adapters; Docker Compose; curate `config/pruning.yaml` (boundary processes, allowlist) from noise seen in the lab |
| Pentester | Equivalent scenarios A and B with ground truth; Sigma rule curation (attack side); ATT&CK pattern-rule validation; user-study logistics (recruiting, consent, sessions) |
| Raihan (SOC) | Remaining inferred relations (Zeek ↔ Sysmon, PowerShell 4104, logon); true backward/forward traversal; allowlist and Temp-folder grouping; timeline; technique → tactic mapping from the pinned ATT&CK data; evaluation design (metrics, user-study protocol, SUS) |
| Whole team | Chapters 1–3 by **15 Jan 2027**; feature freeze end of March |
