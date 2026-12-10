# Lab setup checklist — Wazuh path (demo, Dec 2026)

Owner: Security Engineer. Goal: by **17 Dec 2026**, raw Sysmon events from one Windows VM are
searchable in `wazuh-archives-*` and a sample has been exported for the correlation/frontend work.
Scope of the demo: [Resources/ARCHITECTURE.md](../Resources/ARCHITECTURE.md) §13.1. Task list
with due dates: [Resources/TASKS.md](../Resources/TASKS.md) (SE-1 to SE-4).

Tick each box and write the actual value (version, hash, hostname) next to it: the thesis needs
these values for reproducibility.

## 0. Versions (pin before installing)

- [ ] **Wazuh 4.14.x** (latest 4.x stable; 4.14.7 at the time of writing). Record the exact version: `____`
  - Do **not** use Wazuh 5.0 (RC at the time of writing): it removes Filebeat from the pipeline, so
    step 3.2 below no longer applies, and in-place upgrades from 4.x are not supported. Moving to
    5.x would be a separate, deliberate decision.
  - Do not upgrade Wazuh during the thesis. A 4.12 → 4.13 upgrade has been reported to stop
    archive indexing.
- [ ] Windows VM version: `____`; Sysmon version: `____`
- [ ] **sysmon-modular pinned commit:** `____` — copy the generated config to `lab/sysmon/sysmonconfig.xml`
  and record its SHA-256: `____`

## 1. Common

- [ ] All VMs use NTP and the same time source (correlation uses event time in UTC; Zeek later
      needs clocks within a few seconds).
- [ ] Hostnames fixed and recorded (e.g. victim `WS01`): `____`

## 2. Windows victim

- [ ] Install Sysmon with the pinned config:
      `sysmon64.exe -accepteula -i sysmonconfig.xml`
- [ ] Confirm events in Event Viewer → `Microsoft-Windows-Sysmon/Operational` for IDs 1, 3, 11, 13, 22
      (8 and 10 can wait until after the demo).
- [ ] Enable PowerShell Script Block Logging (event 4104) via GPO or registry:
      `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging` → `EnableScriptBlockLogging = 1` (DWORD)
- [ ] Install the Wazuh agent (same version as the manager) and register it with the manager.
- [ ] Add these to the agent's `ossec.conf` (or the agent group's `agent.conf`):

  ```xml
  <localfile>
    <location>Microsoft-Windows-Sysmon/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  <localfile>
    <location>Microsoft-Windows-PowerShell/Operational</location>
    <log_format>eventchannel</log_format>
  </localfile>
  ```

  The Security channel is collected by default; check that its default query filter does not drop
  4624/4625.
- [ ] Restart the agent; it shows as **active** in the dashboard.

## 3. Wazuh manager + indexer

- [ ] **3.1** In `/var/ossec/etc/ossec.conf`, `<global>` section: `<logall_json>yes</logall_json>`;
      restart `wazuh-manager`. Check that `/var/ossec/logs/archives/archives.json` grows.
- [ ] **3.2** In `/etc/filebeat/filebeat.yml`: `archives: enabled: true` (was `false`); restart `filebeat`.
- [ ] **3.3** Dashboard → Stack management → Index patterns → create `wazuh-archives-*`, time field
      **`timestamp`** (not `@timestamp`).
- [ ] **3.4** Discover → `wazuh-archives-*` shows Sysmon events from the victim
      (`data.win.system.channel: "Microsoft-Windows-Sysmon/Operational"`).
- [ ] **3.5** Archives are large: set an index retention policy for `wazuh-archives-*`
      (e.g. 30 days) and check free disk space: `____ GB`.
- [ ] **3.6** Create a **read-only** indexer user/role for the app (read on `wazuh-archives-*` and
      `wazuh-alerts-*` only). Keep its credentials out of code and git (password manager); the
      export CLI reads them from environment variables (step 6), not from a `.env` file.
- [ ] **3.7** Indexer API reachable from the dev machine: `https://<indexer>:9200` (record host/port: `____`).

## 4. Field-name check (input for normalization)

On one real archived event of each type, record the exact field names (Wazuh usually lower-cases
the first letter, e.g. `data.win.eventdata.processGuid`). These go into the field mapping in
`Resources/ARCHITECTURE.md` §3.1. Compare them with the hand-made demo case
(`backend/tests/fixtures/wazuh/demo_chain.json`) and write any difference below the table.

| Sysmon ID | Fields to confirm |
|---|---|
| 1 | `processGuid`, `parentProcessGuid`, `image`, `commandLine`, `parentImage`, `user`, `logonId`, `hashes`, `utcTime` |
| 3 | `processGuid`, `sourceIp`, `sourcePort`, `destinationIp`, `destinationPort`, `protocol` |
| 11 | `processGuid`, `targetFilename` |
| 13 | `processGuid`, `targetObject`, `details` |
| 22 | `processGuid`, `queryName`, `queryResults` |
| all | `data.win.system.eventID`, `eventRecordID`, `computer`, `systemTime`, `channel`; top-level `timestamp`, `agent.name` |

## 5. Demo attack chain (with the Pentester)

- [ ] Pentester runs the demo chain (e.g. PowerShell download → file written → Run key → outbound
      connection) and records ground truth: commands, start/end time (UTC), host.
- [ ] Every step is visible in `wazuh-archives-*`. Missing step → add a small, documented include
      rule in `lab/sysmon/` (see `Resources/ARCHITECTURE.md` §2) and re-run.
- [ ] At least one step raises a Wazuh alert in `wazuh-alerts-*` with `rule.mitre.id` (needed as a
      demo seed).

## 6. Export a sample (target: 17 Dec)

Export the chain's time window (plus ~15 min before/after for noise) with the app's export
CLI. It pulls `wazuh-archives-*` and `wazuh-alerts-*` for one host (scroll API, so no 10,000-hit
limit) and writes `archives.json`, `alerts.json` and `case.json`:

```bash
# Set the read-only credentials from step 3.6 as environment variables
# (full list in backend/app/adapters/wazuh.py):
#   WAZUH_INDEXER_URL, WAZUH_INDEXER_USER, WAZUH_INDEXER_PASSWORD,
#   WAZUH_INDEXER_CA (root CA path) or WAZUH_INDEXER_VERIFY=false (lab only)
cd backend
.venv/Scripts/python -m app.adapters.wazuh_export --host WS01 \
  --start <start UTC, e.g. 2026-12-17T02:45:00Z> --end <end UTC> --out ../cases/ws01-demo
```

The window is about when events *happened* (`systemTime`). Wazuh's `timestamp` is when it
*received* them, so the export queries 15 minutes more on each side and then filters on event
time. If the VM was paused or offline during the attack, raise it, e.g. `--margin 2h`.

Then start the app on the real case, from the repository root: `python run.py --case cases/ws01-demo`
(stop it with Ctrl+C or `python run.py stop`).
`cases/` is git-ignored (real lab logs). Copy a small, anonymised slice into
`backend/tests/fixtures/wazuh/` to replace the hand-made fixtures.
