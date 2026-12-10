# Background

**Thesis (working title):** Attack Reconstruction through Endpoint Telemetry Event Correlation for Attack Mapping
**Status:** draft v4 (10 Dec 2026). Supporting statistics added (M-Trends 2026, SANS 2026, Vectra 2023); prior art extended (SysmonSearch, Sysmon View, Elastic analyzer).

## 1. Multi-stage attacks and Living off the Land

Modern intrusions are rarely a single malicious action. Adversaries increasingly "live off the land"
(LOTL), abusing tools already present on the system so their activity blends in with normal
administration [1]. Community catalogues document these tools: LOLBAS for Windows binaries, scripts
and libraries [2][3], GTFOBins for Unix/Linux [4], and MITRE ATT&CK formalises the behaviour, e.g.
T1218 System Binary Proxy Execution [5].

Attackers also move quickly once inside, while defenders find them late: in 2025 the median time
between initial access and hand-off to a secondary threat group fell to 22 seconds, the global
median dwell time rose to 14 days, and intrusions discovered through external notification took a
median of 25 days compared with about nine days for those detected internally [35].

Because every step uses a legitimate tool, evidence is fragmented across process, network, file and
registry telemetry, and no single event reveals the whole intrusion. At the same time, these
catalogues give defenders a well-defined set of suspicious behaviours that can serve as **seed
events** from which an investigation, and therefore an attack reconstruction, can begin.

## 2. Analysts stitch multi-source logs together by hand

In a typical SOC built on a SIEM such as Wazuh, the evidence of one incident is spread across
several log sources: Sysmon process, file, registry and network events, PowerShell script-block
logs, Windows logon events, and network logs from a sensor such as Zeek. Each source is shown as a
separate, flat list of events. To understand what happened, a security analyst has to pivot between
these sources manually, copying process IDs, IP addresses and timestamps from one query into the
next and rebuilding the chain of events in their head or in notes. This takes time, depends heavily
on the analyst's experience, and makes it easy to miss a step of the attack. The 2026 SANS SOC
Survey reports that frontline practitioners describe their main obstacle as "too many uncorrelated
alerts, too many unintegrated tools, not enough context" [36]. Alert volume compounds the problem:
in a vendor-sponsored survey of 2,000 SOC analysts, teams received an average of 4,484 alerts per
day and reported that 67% of them were ignored [37]. Vendors of commercial
EDR platforms describe the same problem: without automatic correlation, analysts can spend hours,
days or weeks correlating logs and linking events manually [10].

A graph is a natural fit for this problem: processes, files, IPs, domains and registry keys become
nodes, and the actions between them become edges. When events from multiple log sources are joined
into one graph, the analyst can follow the attack visually instead of reconstructing it query by query.

## 3. Commercial attack mapping is proprietary

Commercial EDR/XDR platforms correlate this telemetry automatically. CrowdStrike Falcon relates IOCs,
devices and processes in its Threat Graph [6][7], maps the scope of an incident in its Workbench
incident graph [8], and presents each detection with a process tree and ATT&CK context [9].
SentinelOne Storyline links related events under a single identifier so analysts do not have to
correlate logs manually [10][11].

These capabilities are closed, licensed, and bound to each vendor's proprietary sensor and data
model. Organisations that rely on free telemetry such as Sysmon together with open-source SIEMs such
as Wazuh have no equivalent, integrated attack-mapping capability.

## 4. Gaps in open-source tools and academic research

Open-source projects cover only part of the problem. OpenEDR and WHIDS focus on agents and detection
[12][13]; EDR Process Explorer draws a process tree from CrowdStrike CSV exports only [14];
PSTree Nodaliser outputs process lineage inside Splunk without rendering it [15]. weirflow-engine
assembles an investigation tree and timeline from several log sources, but the correlation logic is
written by hand in each workflow, it has no Sysmon or ATT&CK awareness, and its output is a tree
rather than a graph [24].

Closest to this work are tools that already visualise Sysmon data. JPCERT/CC's SysmonSearch
aggregates Sysmon logs in Elasticsearch and shows processes, files and registry entries as linked
nodes in a Kibana plugin [31][32]. Sysmon View groups and correlates Sysmon events offline by
executable name, process GUID and time, stored in a local SQLite database [33]. Elastic Security's
visual event analyzer draws a process graph from Elastic Defend data or from Sysmon events shipped
by Winlogbeat with `process.entity_id` [34]; it is free to use but source-available rather than
open source and tied to the Elastic Stack. These tools show that Sysmon graphs are feasible, but each
is limited to a single telemetry source (Sysmon), offers no seed-based backward/forward
reconstruction with confidence-labelled links, no noise pruning, no ATT&CK technique and tactic
annotation of the graph, and no integration with Wazuh or network logs from Zeek.

Academic research on provenance-based attack investigation is extensive, including GrAALF, RapSheet,
KAIROS, ProGQL, Provexa and SecTracer [16]–[22]. These systems remain research prototypes that often
require model training or specialised provenance capture, and the decisions of GNN-based detectors
are noted to be hard for SOC analysts to interpret [23].

**Gap:** an open-source, vendor-agnostic tool that, starting from a seed event, automatically
correlates **multiple** common telemetry sources (Sysmon process, network, file and registry events,
PowerShell, Windows logons and Zeek) into one pruned, confidence-labelled, ATT&CK-annotated attack
map usable by SOC analysts on top of an open-source SIEM (Wazuh).

## 5. Objective

The main objective of this research is to **make log analysis easier and faster for security
analysts** by presenting events from multiple log sources (Sysmon, PowerShell, Windows Security and
Zeek) as **one correlated, interactive graph** — the attack map — instead of separate lists of events
that the analyst must connect by hand.

## 6. Research questions (draft)

- **RQ1.** How can heterogeneous endpoint telemetry (process, network, file, registry events) be
  correlated, starting from a seed event, to reconstruct a multi-stage attack?
- **RQ2.** How accurately does the reconstruction separate attack-related events from benign noise,
  compared with the ground truth of simulated attacks?
- **RQ3.** Does a multi-log, ATT&CK-annotated attack map make investigation easier and faster for
  security analysts than manual investigation in the Wazuh Dashboard?

## 7. Proposed solution (summary)

An open-source web application that ingests Sysmon, PowerShell and Security logs through Wazuh [25]
plus Zeek network logs [26], normalises them to an ECS subset [27], starts from a seed (a curated
Sigma rule hit [28], a Wazuh alert, or an analyst's pick), correlates related events with rule-based
graph traversal, prunes noise, tags nodes with MITRE ATT&CK techniques and tactics [29], and shows
the result as an interactive attack map with a synchronised timeline. Evaluation uses a lab with an
Active Directory domain, attack scenarios from Atomic Red Team [30] and manual end-to-end scenarios,
and compares against manual investigation in the Wazuh Dashboard. Details: `ARCHITECTURE.md`.

## References

1. CISA, NSA, FBI et al., "Identifying and Mitigating Living Off the Land Techniques," joint guide, 2024. https://www.cyber.gov.au/node/396
2. LOLBAS Project, "Living Off The Land Binaries, Scripts and Libraries." https://lolbas-project.github.io/
3. LOLBAS Project, GitHub repository. https://github.com/LOLBAS-Project/LOLBAS
4. GTFOBins. https://gtfobins.github.io/
5. MITRE ATT&CK, "T1218 System Binary Proxy Execution." https://attack.mitre.org/techniques/T1218/
6. Maltego, "CrowdStrike ThreatGraph" (Falcon Threat Graph API). https://docs.maltego.com/support/solutions/articles/15000033650-crowdstrike-threatgraph
7. CrowdStrike, "CrowdStrike Threat Graph." https://www.crowdstrike.com/en-us/platform/threat-graph/
8. CrowdStrike, "AI-Powered Investigation" (Falcon Workbench incident graph). https://www.crowdstrike.com/en-au/platform/endpoint-security/ai-powered-investigation/
9. InventiveHQ, "How to Investigate a Security Incident Using CrowdStrike Falcon." https://inventivehq.com/knowledge-base/crowdstrike/how-to-investigate-a-security-incident-using-crowdstrike-falcon
10. SentinelOne, "ActiveEDR / Storyline" datasheet. https://www.exclusive-networks.com/uk/wp-content/uploads/sites/28/2020/12/sentinel-one-active-.pdf
11. SentinelOne, "SentinelOne Unveils Storyline Active Response (STAR) to Transform XDR," press release. https://www.sentinelone.com/press/sentinelone-unveils-storyline-active-response-star-to-transform-xdr/
12. Comodo Security, "OpenEDR," GitHub repository. https://github.com/ComodoSecurity/openedr
13. 0xrawsec, "WHIDS: Open Source EDR for Windows," GitHub repository. https://github.com/0xrawsec/whids
14. mohamedaymenkarmous, "EDR Process Explorer," GitHub repository. https://github.com/mohamedaymenkarmous/EDR-Process-Explorer
15. Splunkbase, "PSTree Nodaliser for Splunk," app 9169, 2026. https://splunkbase.splunk.com/app/9169
16. O. Setayeshfar et al., "GrAALF: Supporting Graphical Analysis of Audit Logs for Forensics," arXiv:1909.00902. https://arxiv.org/abs/1909.00902
17. W. U. Hassan et al., "Tactical Provenance Analysis for Endpoint Detection and Response Systems" (RapSheet), IEEE S&P, 2020. https://www.cs.virginia.edu/~hur7wv/papers/hassan-oakland20.pdf
18. Z. Cheng et al., "KAIROS: Practical Intrusion Detection and Investigation using Whole-system Provenance," IEEE S&P, 2024. https://arxiv.org/abs/2308.05034
19. KAIROS implementation, GitHub repository. https://github.com/ubc-provenance/kairos
20. F. Shao, J. Zou, Z. Cao, X. Xiao, "ProGQL: A Provenance Graph Query System for Cyber Attack Investigation," arXiv:2510.22400, 2025. https://arxiv.org/abs/2510.22400
21. S. A. Tsegai et al., "Enabling Efficient Attack Investigation via Human-in-the-Loop Security Analysis" (Provexa), arXiv:2211.05403. https://arxiv.org/abs/2211.05403
22. "SecTracer: A Framework for Uncovering the Root Causes of Network Intrusions via Security Provenance," arXiv:2511.09266, 2025. https://arxiv.org/abs/2511.09266
23. Explainable temporal-graph provenance IDS for SOC analysts (VA-TGExplainer), arXiv:2512.18199, 2025. https://arxiv.org/pdf/2512.18199v1.pdf
24. AmdaaRaijen, "weirflow-engine," GitHub repository, v0.1.0, 2026. https://github.com/AmdaaRaijen/weirflow-engine
25. Wazuh, open-source security platform. https://wazuh.com/
26. Zeek Network Security Monitor. https://zeek.org/
27. Elastic, "Elastic Common Schema (ECS)." https://www.elastic.co/guide/en/ecs/current/index.html
28. SigmaHQ, "Sigma: Generic Signature Format for SIEM Systems." https://github.com/SigmaHQ/sigma
29. MITRE, "ATT&CK Enterprise Matrix." https://attack.mitre.org/
30. Red Canary, "Atomic Red Team." https://github.com/redcanaryco/atomic-red-team
31. JPCERT/CC, "SysmonSearch," GitHub repository. https://github.com/JPCERTCC/SysmonSearch
32. JPCERT/CC, "Visualise Sysmon Logs and Detect Suspicious Device Behaviour -SysmonSearch-," blog, Sep 2018. https://blogs.jpcert.or.jp/en/2018/09/visualise-sysmon-logs-and-detect-suspicious-device-behaviour--sysmonsearch.html
33. N. Shalabi, "SysmonTools (Sysmon View, Sysmon Shell, Sysmon Box)," GitHub repository. https://github.com/nshalabi/SysmonTools
34. Elastic, "Visual event analyzer," Elastic Security documentation. https://www.elastic.co/guide/en/security/current/visual-event-analyzer.html
35. Mandiant (Google Cloud), "M-Trends 2026: Data, Insights, and Strategies From the Frontlines," Mar 2026. https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026 (executive edition: https://services.google.com/fh/files/misc/m-trends-2026-executive-edition-en.pdf)
36. C. Crowley, "2026 SANS SOC Survey Insights: A Decade of Evolution in Cyber Defense," SANS Institute, Jun 2026, p. 3. https://www.elastic.co/pdf/sans-2026-soc-survey-insights-decade-evolution-cyber-defense.pdf
37. Vectra AI, "2023 State of Threat Detection: The Defenders' Dilemma," research report (vendor-sponsored survey, n = 2,000), Jul 2023. https://www.vectra.ai/resources/research-reports/2023-state-of-threat-detection

Also used in the design (see ARCHITECTURE.md): Microsoft Sysinternals Sysmon
(https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), sysmon-modular by Olaf Hartong
(https://github.com/olafhartong/sysmon-modular), pySigma (https://github.com/SigmaHQ/pySigma),
MITRE ATT&CK Navigator (https://mitre-attack.github.io/attack-navigator/),
Cytoscape.js (https://js.cytoscape.org/).
