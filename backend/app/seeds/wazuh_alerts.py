"""Seeds from Wazuh alerts: join each alert to its archived event and read rule + ATT&CK info.

Only rule information is taken from `wazuh-alerts-*`; the event itself always comes from
`wazuh-archives-*`, so each event is stored once (docs/ARCHITECTURE.md §2).
"""

import logging
from dataclasses import dataclass, field
from typing import Any

from app.model import NormalizedEvent
from app.normalize.wazuh_event import wazuh_event_id

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class AttackTag:
    """One ATT&CK technique with the tactics reported for it.

    Wazuh lists tactics per alert, not per technique, so every technique of an alert carries the
    alert's full tactic list. The pinned MITRE STIX bundle will refine this after the demo.
    """

    technique_id: str
    technique: str
    tactics: tuple[str, ...]


@dataclass
class AlertSeed:
    """A Wazuh alert usable as a seed; `event_id` names the archived event it fired on."""

    event_id: str
    rule_id: str
    level: int
    description: str
    timestamp: str | None
    attack: list[AttackTag] = field(default_factory=list)


@dataclass
class AlertMatch:
    """Alerts joined to archived events, plus alerts whose event is missing from the case."""

    seeds: list[AlertSeed]
    unmatched: list[AlertSeed]


def match_alerts(alert_docs: list[dict[str, Any]], events: list[NormalizedEvent]) -> AlertMatch:
    """Join Wazuh alerts to the case's archived events by host + channel + EventRecordID.

    Args:
        alert_docs: Documents from `wazuh-alerts-*` (the `_source` part of search hits).
        events: Normalized archive events of the case.

    Returns:
        Matched seeds and unmatched alerts (reported, never dropped silently).

    Raises:
        KeyError: If an alert lacks `agent.name`, `rule` or the `data.win.system` block.
    """
    known = {e.id for e in events}
    result = AlertMatch(seeds=[], unmatched=[])
    for doc in alert_docs:
        seed = _alert_seed(doc)
        (result.seeds if seed.event_id in known else result.unmatched).append(seed)
    if result.unmatched:
        log.warning("%d alert(s) have no archived event in this case", len(result.unmatched))
    return result


def _alert_seed(doc: dict[str, Any]) -> AlertSeed:
    rule = doc["rule"]
    mitre = rule.get("mitre") or {}
    ids: list[str] = mitre.get("id") or []
    names: list[str] = mitre.get("technique") or []
    tactics = tuple(mitre.get("tactic") or [])
    attack = [
        AttackTag(technique_id, names[i] if i < len(names) else "", tactics)
        for i, technique_id in enumerate(ids)
    ]
    return AlertSeed(
        event_id=wazuh_event_id(doc),
        rule_id=str(rule["id"]),
        level=int(rule.get("level", 0)),
        description=rule.get("description", ""),
        timestamp=doc.get("timestamp"),
        attack=attack,
    )
