# Wazuh archive fixtures

`demo_chain.json` is **hand-made** in the shape of `wazuh-archives-*` documents (Wazuh 4.x,
eventchannel decoder). It stands in for real lab data until the Security Engineer exports a real
sample (`lab/wazuh-setup-checklist.md` §6). Field names and the doubled backslashes in paths are
assumptions to check against real archives (checklist §4).

Host `WS01`, all times UTC, 15 Dec 2026 unless noted.

| Record | Sysmon ID | What happens | Attack? |
|---|---|---|---|
| 1001 | 1 | `explorer.exe` starts `powershell.exe` (download cradle) | yes (seed) |
| 1002 | 22 | powershell resolves `evil.example` → 203.0.113.5 | yes |
| 1003 | 3 | powershell connects to 203.0.113.5:443 | yes |
| 1004 | 11 | powershell writes `C:\Users\alice\AppData\Roaming\upd.exe` | yes |
| 1005 | 13 | powershell sets Run key `Updater` → upd.exe | yes |
| 1006 | 1 | `explorer.exe` starts `upd.exe` (03:05) | yes |
| 1007, 1008 | 3 | upd.exe connects twice to 203.0.113.5:8080 | yes |
| 1011 | 3 | upd.exe connects to 198.51.100.7:443 on **17 Dec** (outside a 24 h window) | yes, out of window |
| 1009 | 1 | `explorer.exe` starts `notepad.exe` | no (noise) |
| 1010 | 3 | `svchost.exe` connects to 13.107.4.50:443 | no (noise) |
| 1012 | 5 | powershell terminates (event type not mapped yet) | — |
| 1013 | 3 | `msedge.exe` connects to the same 203.0.113.5:443 (03:20) | no (shared IP; hidden behind the IP node until expanded) |

`demo_alerts.json` is **hand-made** in the shape of `wazuh-alerts-*` documents. Rule ids
`9001xx` are placeholders, not real Wazuh ruleset ids; the Pentester replaces this file with real
alerts from the lab (checklist §5–6).

| Alert rule | On record | ATT&CK | Note |
|---|---|---|---|
| 900101 (level 12) | 1001 | T1059.001, T1105 | PowerShell download cradle |
| 900113 (level 10) | 1005 | T1547.001 | Run key set |
| 900199 (level 8) | 9999 | — | its event is not in the archive export (must be reported, not dropped) |
