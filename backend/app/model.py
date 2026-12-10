"""Core data model: normalized events split into entities (nodes) and relations (edges)."""

from dataclasses import dataclass, field
from typing import Any, Literal

Confidence = Literal["certain", "inferred"]


@dataclass
class Entity:
    """A graph node: process, file, ip, domain, registry_key, user or host."""

    id: str
    type: str
    label: str
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class Edge:
    """A relation between two entities, backed by one or more source events."""

    source: str
    target: str
    relation: str
    confidence: Confidence
    event_ids: list[str] = field(default_factory=list)
    attrs: dict[str, Any] = field(default_factory=dict)


@dataclass
class NormalizedEvent:
    """One source event: ECS-subset fields, the untouched raw log, and its graph pieces.

    `subject` is the entity id of the acting process (the one the event is "about").
    """

    id: str
    ecs: dict[str, Any]
    raw: dict[str, Any]
    subject: str | None = None
    entities: list[Entity] = field(default_factory=list)
    edges: list[Edge] = field(default_factory=list)
