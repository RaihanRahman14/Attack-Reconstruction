"""Merge normalized events into one in-memory NetworkX graph."""

from datetime import datetime, timedelta

import networkx as nx

from app.model import Entity, NormalizedEvent
from app.normalize.wazuh_event import file_entity


def event_time(event: NormalizedEvent) -> datetime:
    """Return the event time (UTC) of a normalized event.

    Args:
        event: A normalized event with an ISO 8601 `@timestamp`.

    Returns:
        The timezone-aware event time.

    Raises:
        ValueError: If `@timestamp` is not ISO 8601.
    """
    return datetime.fromisoformat(event.ecs["@timestamp"])


def build_graph(
    events: list[NormalizedEvent], file_exec_max_delay: timedelta
) -> nx.MultiDiGraph:
    """Merge entities and edges of all events, then add inferred relations.

    Identical relations collapse into one edge. Node attribute `entity` holds the Entity. Edges
    are keyed by relation and carry `confidence`, `event_ids` (every backing event) and `attrs`.

    Args:
        events: Normalized events of one case.
        file_exec_max_delay: Longest gap between a file being written and a process starting
            from it for the two to be linked.

    Returns:
        A directed multigraph (one edge per source, target and relation).
    """
    graph = _merge_events(events)
    _link_written_files_to_processes(graph, events, file_exec_max_delay)
    return graph


def _merge_events(events: list[NormalizedEvent]) -> nx.MultiDiGraph:
    graph = nx.MultiDiGraph()
    for event in events:
        for entity in event.entities:
            _add_entity(graph, entity)
        for edge in event.edges:
            if graph.has_edge(edge.source, edge.target, key=edge.relation):
                data = graph.edges[edge.source, edge.target, edge.relation]
                data["event_ids"].extend(edge.event_ids)
            else:
                graph.add_edge(edge.source, edge.target, key=edge.relation,
                               confidence=edge.confidence, event_ids=list(edge.event_ids),
                               attrs=dict(edge.attrs))
    return graph


def _link_written_files_to_processes(
    graph: nx.MultiDiGraph, events: list[NormalizedEvent], max_delay: timedelta
) -> None:
    """Inferred (strong): a file written earlier is the image of a process started later.

    Adds `process -executed-> file` backed by the latest qualifying write and the process
    creation event. Matching is by host + case-insensitive path, so it is never 'certain'.
    """
    times = {e.id: event_time(e) for e in events}
    for event in events:
        if event.ecs.get("event.code") != "1" or not event.ecs.get("process.executable"):
            continue
        file_id = file_entity(event.ecs["host.name"], event.ecs["process.executable"]).id
        if file_id not in graph:
            continue
        started = times[event.id]
        writes = [
            write_id
            for _, _, relation, data in graph.in_edges(file_id, keys=True, data=True)
            if relation == "wrote"
            for write_id in data["event_ids"]
            if timedelta(0) <= started - times[write_id] <= max_delay
        ]
        if writes:
            latest = max(writes, key=times.__getitem__)
            graph.add_edge(event.subject, file_id, key="executed", confidence="inferred",
                           event_ids=[latest, event.id], attrs={})


def _add_entity(graph: nx.MultiDiGraph, entity: Entity) -> None:
    if entity.id not in graph:
        graph.add_node(entity.id, entity=Entity(entity.id, entity.type, entity.label,
                                                dict(entity.attrs)))
        return
    known: Entity = graph.nodes[entity.id]["entity"]
    for key, value in entity.attrs.items():
        known.attrs.setdefault(key, value)
