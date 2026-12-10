"""FastAPI app for the demo.

Cases are loaded at start-up from Wazuh exports (JSON lists of `_source` documents): archived
events and, optionally, alerts. The SQLite case store and ingest from the Indexer replace this
after the demo.

Run (from backend/):  .venv/Scripts/python -m uvicorn app.api.main:app --reload
Environment: AM_CASE_FILE   (archive JSON; default: the hand-made demo fixture),
             AM_ALERTS_FILE (alerts JSON; default: the hand-made demo alerts; "" for none),
             AM_CONFIG_DIR  (default: ../config).
"""

import json
import logging
import os
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.config import MapConfig, format_duration, load_config, parse_duration
from app.correlate.attack_map import AttackMap, build_attack_map
from app.model import NormalizedEvent
from app.normalize.wazuh_event import normalize_wazuh_event
from app.seeds.wazuh_alerts import AlertMatch, AlertSeed, match_alerts

log = logging.getLogger(__name__)

BACKEND_DIR = Path(__file__).resolve().parents[2]
FIXTURE_DIR = BACKEND_DIR / "tests" / "fixtures" / "wazuh"
DEFAULT_CONFIG_DIR = BACKEND_DIR.parent / "config"


@dataclass(frozen=True)
class CaseSource:
    """Files a case is loaded from: archived events and (optionally) alerts."""

    archives: Path
    alerts: Path | None = None


@dataclass
class Case:
    """A loaded case: normalized events by id and alerts joined to them."""

    events: dict[str, NormalizedEvent]
    alerts: AlertMatch


MAX_HOPS_LIMIT = 50
MAX_NODES_LIMIT = 10_000


class MapRequest(BaseModel):
    """Seed plus optional per-map overrides of the YAML defaults."""

    seed_event_id: str = Field(min_length=1, max_length=512)
    max_hops: int | None = Field(default=None, ge=0, le=MAX_HOPS_LIMIT)
    max_nodes: int | None = Field(default=None, ge=1, le=MAX_NODES_LIMIT)
    window_before: str | None = Field(default=None, max_length=16)  # e.g. "24h"
    window_after: str | None = Field(default=None, max_length=16)
    # Hidden (boundary or leaf) node ids the analyst chose to expand.
    expand: list[Annotated[str, Field(min_length=1, max_length=512)]] = Field(
        default_factory=list, max_length=500)


def create_app(cases: dict[str, CaseSource], config_dir: Path) -> FastAPI:
    """Build the API with the given cases loaded in memory.

    Args:
        cases: Case id -> files to load it from.
        config_dir: Directory with correlation.yaml and pruning.yaml.

    Returns:
        The FastAPI application.

    Raises:
        FileNotFoundError: If a case file or config file is missing.
    """
    config = load_config(config_dir)
    loaded = {case_id: _load_case(source) for case_id, source in cases.items()}
    api = FastAPI(title="Attack Mapping")

    @api.middleware("http")
    async def log_requests(request: Request, call_next: Callable) -> Response:
        response = await call_next(request)
        log.info("%s %s -> %d", request.method, request.url.path, response.status_code)
        return response

    def get_case(case_id: str) -> Case:
        if case_id not in loaded:
            raise HTTPException(404, f"unknown case: {case_id}")
        return loaded[case_id]

    @api.get("/api/config")
    def get_config() -> dict[str, Any]:
        """Map defaults from the YAML config and the bounds a map request accepts."""
        return {
            "defaults": {
                "max_hops": config.max_hops,
                "max_nodes": config.max_nodes,
                "window_before": format_duration(config.window_before),
                "window_after": format_duration(config.window_after),
            },
            "limits": {"max_hops": MAX_HOPS_LIMIT, "max_nodes": MAX_NODES_LIMIT},
        }

    @api.get("/api/cases")
    def list_cases() -> list[dict[str, Any]]:
        """List loaded cases."""
        return [{"id": cid, "events": len(c.events), "alerts": len(c.alerts.seeds)}
                for cid, c in loaded.items()]

    @api.get("/api/cases/{case_id}/seeds")
    def list_seeds(case_id: str) -> dict[str, Any]:
        """Alert seeds (most severe first) and alerts whose event is missing from the case."""
        alerts = get_case(case_id).alerts
        seeds = sorted(alerts.seeds, key=lambda s: (-s.level, s.timestamp or ""))
        return {"seeds": [_alert_json(s) for s in seeds],
                "unmatched": [_alert_json(s) for s in alerts.unmatched]}

    @api.get("/api/cases/{case_id}/events")
    def list_events(case_id: str) -> list[dict[str, Any]]:
        """Event summaries in time order, for the manual seed pick."""
        events = sorted(get_case(case_id).events.values(), key=lambda e: e.ecs["@timestamp"])
        return [_event_summary(e) for e in events]

    @api.get("/api/cases/{case_id}/events/{event_id:path}")
    def get_event(case_id: str, event_id: str) -> dict[str, Any]:
        """One event with its ECS fields and raw log (detail panel)."""
        events = get_case(case_id).events
        if event_id not in events:
            raise HTTPException(404, f"unknown event: {event_id}")
        event = events[event_id]
        return {"id": event.id, "ecs": event.ecs, "raw": event.raw}

    @api.post("/api/cases/{case_id}/map")
    def build_map(case_id: str, request: MapRequest) -> dict[str, Any]:
        """Build the attack map around a seed event."""
        case = get_case(case_id)
        if request.seed_event_id not in case.events:
            raise HTTPException(404, f"unknown seed event: {request.seed_event_id}")
        try:
            map_config = _with_overrides(config, request)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        try:
            attack_map = build_attack_map(list(case.events.values()), request.seed_event_id,
                                          map_config, alerts=case.alerts.seeds,
                                          expand=frozenset(request.expand))
        except KeyError as error:
            raise HTTPException(422, f"cannot use this event as a seed: {error}") from error
        return _map_json(attack_map)

    return api


def _load_case(source: CaseSource) -> Case:
    docs = json.loads(source.archives.read_text(encoding="utf-8"))
    events = [normalize_wazuh_event(doc) for doc in docs]
    alert_docs = (json.loads(source.alerts.read_text(encoding="utf-8"))
                  if source.alerts else [])
    log.info("loaded %d events and %d alerts from %s", len(events), len(alert_docs),
             source.archives)
    return Case(events={e.id: e for e in events}, alerts=match_alerts(alert_docs, events))


def _with_overrides(config: MapConfig, request: MapRequest) -> MapConfig:
    changes: dict[str, int | timedelta] = {}
    if request.max_hops is not None:
        changes["max_hops"] = request.max_hops
    if request.max_nodes is not None:
        changes["max_nodes"] = request.max_nodes
    if request.window_before:
        changes["window_before"] = parse_duration(request.window_before)
    if request.window_after:
        changes["window_after"] = parse_duration(request.window_after)
    return replace(config, **changes)


def _alert_json(alert: AlertSeed) -> dict[str, Any]:
    return asdict(alert)


def _event_summary(event: NormalizedEvent) -> dict[str, Any]:
    ecs = event.ecs
    return {
        "id": event.id,
        "timestamp": ecs.get("@timestamp"),
        "code": ecs.get("event.code"),
        "host": ecs.get("host.name"),
        "process": ecs.get("process.executable"),
        "command_line": ecs.get("process.command_line"),
        "seedable": event.subject is not None,
    }


def _map_json(attack_map: AttackMap) -> dict[str, Any]:
    nodes = [
        {
            "id": node_id,
            "type": node.entity.type,
            "label": node.entity.label,
            "attrs": node.entity.attrs,
            "seed": node.seed,
            "boundary": node.boundary,
            "hidden_neighbors": node.hidden_neighbors,
            "attack": [asdict(tag) for tag in node.attack],
            "alerts": node.alerts,
        }
        for node_id, node in attack_map.nodes.items()
    ]
    edges = [
        {
            "id": e.key,
            "source": e.source,
            "target": e.target,
            "relation": e.relation,
            "confidence": e.confidence,
            "count": e.count,
            "event_ids": e.event_ids,
            "attrs": e.attrs,
        }
        for e in attack_map.edges
    ]
    return {"seed": attack_map.seed, "nodes": nodes, "edges": edges,
            "truncated": attack_map.truncated}


def _default_alerts_file() -> Path | None:
    value = os.environ.get("AM_ALERTS_FILE", str(FIXTURE_DIR / "demo_alerts.json"))
    return Path(value) if value else None


app = create_app(
    {"demo": CaseSource(
        archives=Path(os.environ.get("AM_CASE_FILE", FIXTURE_DIR / "demo_chain.json")),
        alerts=_default_alerts_file(),
    )},
    Path(os.environ.get("AM_CONFIG_DIR", DEFAULT_CONFIG_DIR)),
)
