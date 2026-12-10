"""Build an attack map: BFS from a seed event over the correlated graph, with limits and pruning."""

from collections import deque
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from typing import Any

import networkx as nx

from app.config import MapConfig
from app.correlate.graph import build_graph, edge_key, event_time
from app.enrich.alert_tags import attach_alert_tags
from app.model import Confidence, Entity, NormalizedEvent
from app.prune.boundary import is_boundary
from app.seeds.wazuh_alerts import AlertSeed, AttackTag


@dataclass
class MapNode:
    """A node shown on the map. `hidden_neighbors` counts pruned neighbours the UI can expand."""

    entity: Entity
    seed: bool = False
    boundary: bool = False
    hidden_neighbors: int = 0
    attack: list[AttackTag] = field(default_factory=list)
    alerts: list[str] = field(default_factory=list)  # rule ids of alerts on this node's events


@dataclass
class MapEdge:
    """An edge shown on the map.

    For certain edges every backing event is one occurrence (repeats are aggregated, `count`
    > 1). An inferred edge is one inference whose `event_ids` are its evidence, so `count` is 1.
    """

    source: str
    target: str
    relation: str
    confidence: Confidence
    event_ids: list[str]
    attrs: dict = field(default_factory=dict)

    @property
    def count(self) -> int:
        """Number of occurrences of this (possibly aggregated) relation in the time window."""
        return len(self.event_ids) if self.confidence == "certain" else 1

    @property
    def key(self) -> str:
        """Unique id of this edge on the map (two edges may share source, target, relation)."""
        return f"{self.source}|{edge_key(self.relation, self.attrs)}|{self.target}"


@dataclass
class AttackMap:
    """Result of one correlation run."""

    seed: str
    nodes: dict[str, MapNode]
    edges: list[MapEdge]
    truncated: bool = False


def build_attack_map(
    events: list[NormalizedEvent],
    seed_event_id: str,
    config: MapConfig,
    alerts: Sequence[AlertSeed] = (),
    expand: frozenset[str] = frozenset(),
) -> AttackMap:
    """Reconstruct the attack around a seed event.

    Traversal runs in both directions (root cause and impact) from the seed event's acting
    process, within `config.max_hops` hops and the time window around the seed. Boundary
    processes and leaf entity types (e.g. ip, domain) are shown but not expanded, unless the
    analyst asked for them in `expand`; their other neighbours are counted as hidden.
    Alerts on events inside the window add ATT&CK tags to the acting process node.

    Args:
        events: Normalized events of the case.
        seed_event_id: Id of the seed event (Wazuh alert match or analyst pick).
        config: Traversal limits and pruning rules.
        alerts: Wazuh alerts joined to the case's events (from match_alerts).
        expand: Ids of boundary or leaf nodes to expand anyway.

    Returns:
        The attack map.

    Raises:
        KeyError: If no event has the seed id, or the seed event has no acting entity.
    """
    by_id = {e.id: e for e in events}
    seed_event = by_id[seed_event_id]
    if seed_event.subject is None:
        raise KeyError(f"seed event {seed_event_id} has no acting entity")
    seed_time = event_time(seed_event)
    start, end = seed_time - config.window_before, seed_time + config.window_after
    in_window = {e.id for e in events if start <= event_time(e) <= end}

    graph = build_graph(events, config.file_exec_max_delay)
    seed = seed_event.subject

    def stops_traversal(node_id: str, entity: Entity) -> bool:
        if node_id == seed or node_id in expand:
            return False
        return (is_boundary(entity, config.boundary_processes)
                or entity.type in config.leaf_entity_types)

    nodes: dict[str, MapNode] = {}
    queue: deque[tuple[str, int]] = deque([(seed, 0)])
    nodes[seed] = MapNode(graph.nodes[seed]["entity"], seed=True)
    truncated = False
    while queue and not truncated:
        current, depth = queue.popleft()
        if stops_traversal(current, nodes[current].entity) or depth >= config.max_hops:
            continue
        for neighbor in _window_neighbors(graph, current, in_window):
            if neighbor not in nodes:
                if len(nodes) >= config.max_nodes:
                    truncated = True
                    break
                nodes[neighbor] = MapNode(graph.nodes[neighbor]["entity"])
                queue.append((neighbor, depth + 1))

    # Marked after the traversal, so nodes still queued when it was truncated are marked too.
    for node_id, node in nodes.items():
        node.boundary = node_id != seed and is_boundary(node.entity, config.boundary_processes)
        if stops_traversal(node_id, node.entity):
            node.hidden_neighbors = sum(
                1 for n in _window_neighbors(graph, node_id, in_window) if n not in nodes
            )
    attach_alert_tags(nodes, alerts, by_id, in_window)
    return AttackMap(seed=seed, nodes=nodes, edges=_map_edges(graph, nodes, in_window),
                     truncated=truncated)


def _window_neighbors(graph: nx.MultiDiGraph, node: str, in_window: set[str]) -> list[str]:
    """Neighbours in either direction joined by at least one edge with an in-window event."""
    found: dict[str, None] = {}
    for source, target, data in _incident_edges(graph, node):
        if any(e in in_window for e in data["event_ids"]):
            found[target if source == node else source] = None
    return list(found)


def _incident_edges(
    graph: nx.MultiDiGraph, node: str
) -> Iterator[tuple[str, str, dict[str, Any]]]:
    yield from graph.out_edges(node, data=True)
    yield from graph.in_edges(node, data=True)


def _map_edges(
    graph: nx.MultiDiGraph, nodes: dict[str, MapNode], in_window: set[str]
) -> list[MapEdge]:
    edges = []
    for source, target, data in graph.edges(data=True):
        if source not in nodes or target not in nodes:
            continue
        event_ids = [e for e in data["event_ids"] if e in in_window]
        if event_ids:
            edges.append(MapEdge(source, target, data["relation"], data["confidence"], event_ids,
                                 dict(data["attrs"])))
    return edges
