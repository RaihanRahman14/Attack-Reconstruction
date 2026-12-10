"""ATT&CK enrichment from Wazuh alerts (`rule.mitre.*`): tag the process that acted in the event."""

from collections.abc import Iterable, Mapping
from typing import Protocol

from app.model import NormalizedEvent
from app.seeds.wazuh_alerts import AlertSeed, AttackTag


class TaggableNode(Protocol):
    """A map node that can carry ATT&CK tags and the ids of the alerts behind them."""

    attack: list[AttackTag]
    alerts: list[str]


def attach_alert_tags(
    nodes: Mapping[str, TaggableNode],
    alerts: Iterable[AlertSeed],
    events: Mapping[str, NormalizedEvent],
    in_window: set[str],
) -> None:
    """Add each in-window alert's techniques and rule id to the event's acting process node.

    Args:
        nodes: Map nodes by entity id (modified in place).
        alerts: Alerts already joined to archived events.
        events: Normalized events by id.
        in_window: Ids of events inside the map's time window.
    """
    for alert in alerts:
        event = events.get(alert.event_id)
        if event is None or event.id not in in_window or event.subject not in nodes:
            continue
        node = nodes[event.subject]
        if alert.rule_id not in node.alerts:
            node.alerts.append(alert.rule_id)
        known = {t.technique_id for t in node.attack}
        node.attack.extend(t for t in alert.attack if t.technique_id not in known)
