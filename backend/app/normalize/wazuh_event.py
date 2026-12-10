"""Normalize one Wazuh archive document (Windows eventchannel) into ECS fields, entities and edges.

Field names follow Wazuh 4.x archives (`data.win.system.*`, `data.win.eventdata.*`, first letter
lower-cased). They are assumptions until checked against real lab data
(lab/wazuh-setup-checklist.md §4).
"""

from typing import Any

from app.model import Edge, Entity, NormalizedEvent

SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def normalize_wazuh_event(doc: dict[str, Any]) -> NormalizedEvent:
    """Normalize one Wazuh archive document.

    The raw document is always kept on the result. Event types without a mapping still produce a
    NormalizedEvent (with base ECS fields and no entities/edges) so no evidence is dropped.

    Args:
        doc: One document from `wazuh-archives-*` (the `_source` part of a search hit).

    Returns:
        The normalized event with ECS-subset fields, raw log, subject, entities and edges.

    Raises:
        KeyError: If the document lacks `agent.name`.
    """
    win = _win_block(doc)
    if win is None:
        # Not a Windows event (e.g. syscheck, SCA, rootcheck): keep it as evidence, no graph.
        ecs = {"@timestamp": doc.get("timestamp"), "event.ingested": doc.get("timestamp"),
               "event.module": doc.get("location"), "agent.name": doc["agent"]["name"]}
        return NormalizedEvent(id=wazuh_event_id(doc), ecs=ecs, raw=doc)

    system = win["system"]
    data = {k: _unescape(v) for k, v in win.get("eventdata", {}).items()}
    host = doc["agent"]["name"]
    channel = system.get("channel", "")
    code = str(system.get("eventID", ""))

    ecs: dict[str, Any] = {
        "@timestamp": _utc_time(data.get("utcTime")) or system.get("systemTime"),
        "event.ingested": doc.get("timestamp"),
        "event.code": code,
        "event.provider": system.get("providerName"),
        "winlog.channel": channel,
        "winlog.record_id": system.get("eventRecordID"),
        "host.name": system.get("computer") or host,
        "agent.name": host,
    }
    event = NormalizedEvent(id=wazuh_event_id(doc), ecs=ecs, raw=doc)

    handler = _SYSMON_HANDLERS.get(code) if channel == SYSMON_CHANNEL else None
    if handler is not None:
        _add_process_fields(ecs, data)
        event.subject = _process_id(host, data["processGuid"])
        event.entities.append(_process_entity(host, data["processGuid"], data.get("image")))
        handler(event, host, data)
    return event


def wazuh_event_id(doc: dict[str, Any]) -> str:
    """Stable id of the Windows event behind a Wazuh archive or alert document.

    The same event appears in `wazuh-archives-*` and (if it raised an alert) `wazuh-alerts-*`;
    host + channel + EventRecordID identifies it in both (docs/ARCHITECTURE.md §2).

    Args:
        doc: A Wazuh archive or alert document.

    Returns:
        '<agent name>:<channel>:<EventRecordID>' for Windows events, otherwise
        '<agent name>:wazuh:<Wazuh document id>'.

    Raises:
        KeyError: If the document lacks `agent.name`.
    """
    host = doc["agent"]["name"]
    win = _win_block(doc)
    if win is None:
        return f"{host}:wazuh:{doc.get('id') or doc.get('timestamp')}"
    system = win["system"]
    return f"{host}:{system.get('channel', '')}:{system.get('eventRecordID')}"


def _win_block(doc: dict[str, Any]) -> dict[str, Any] | None:
    """The `data.win` block of a Windows eventchannel document, or None for other documents."""
    win = (doc.get("data") or {}).get("win")
    return win if isinstance(win, dict) and isinstance(win.get("system"), dict) else None


def _process_creation(event: NormalizedEvent, host: str, data: dict[str, str]) -> None:
    ecs = event.ecs
    ecs["process.command_line"] = data.get("commandLine")
    ecs["process.parent.entity_id"] = data.get("parentProcessGuid")
    ecs["process.parent.pid"] = _int(data.get("parentProcessId"))
    ecs["process.parent.executable"] = data.get("parentImage")
    ecs["process.parent.command_line"] = data.get("parentCommandLine")
    ecs["winlog.logon.id"] = data.get("logonId")
    if "user" in data:
        domain, _, name = data["user"].rpartition("\\")
        ecs["user.name"] = name
        ecs["user.domain"] = domain or None
    for part in (data.get("hashes") or "").split(","):
        algo, _, value = part.partition("=")
        algo = algo.strip().lower()
        if value:
            # ECS keeps the import hash under process.pe, not process.hash.
            field = "process.pe.imphash" if algo == "imphash" else f"process.hash.{algo}"
            ecs[field] = value.strip().lower()

    parent_guid = data.get("parentProcessGuid")
    if parent_guid:
        parent = _process_entity(host, parent_guid, data.get("parentImage"))
        event.entities.append(parent)
        event.edges.append(
            Edge(parent.id, event.subject, "spawned", "certain", [event.id])
        )


def _network_connection(event: NormalizedEvent, host: str, data: dict[str, str]) -> None:
    ecs = event.ecs
    ecs["source.ip"] = data.get("sourceIp")
    ecs["source.port"] = _int(data.get("sourcePort"))
    ecs["destination.ip"] = data.get("destinationIp")
    ecs["destination.port"] = _int(data.get("destinationPort"))
    ecs["network.transport"] = data.get("protocol")

    ip = _ip_entity(ecs["destination.ip"])
    event.entities.append(ip)
    attrs = {
        "destination.port": ecs["destination.port"],
        "network.transport": ecs["network.transport"],
    }
    event.edges.append(Edge(event.subject, ip.id, "connected_to", "certain", [event.id], attrs))


def _dns_query(event: NormalizedEvent, host: str, data: dict[str, str]) -> None:
    name = (data.get("queryName") or "").lower()
    ips = _parse_query_results(data.get("queryResults"))
    event.ecs["dns.question.name"] = name
    event.ecs["dns.resolved_ip"] = ips

    domain = Entity(f"domain:{name}", "domain", name)
    event.entities.append(domain)
    event.edges.append(Edge(event.subject, domain.id, "resolved", "certain", [event.id]))
    for address in ips:
        ip = _ip_entity(address)
        event.entities.append(ip)
        event.edges.append(Edge(domain.id, ip.id, "resolves_to", "certain", [event.id]))


def _file_create(event: NormalizedEvent, host: str, data: dict[str, str]) -> None:
    path = data.get("targetFilename") or ""
    event.ecs["file.path"] = path
    file = file_entity(host, path)
    event.entities.append(file)
    event.edges.append(Edge(event.subject, file.id, "wrote", "certain", [event.id]))


def _registry_value_set(event: NormalizedEvent, host: str, data: dict[str, str]) -> None:
    path = data.get("targetObject") or ""
    values = [data["details"]] if data.get("details") else []
    event.ecs["registry.path"] = path
    event.ecs["registry.data.strings"] = values

    key = Entity(f"registry_key:{host}:{path.lower()}", "registry_key",
                 path.rsplit("\\", 1)[-1], {"registry.path": path})
    event.entities.append(key)
    attrs = {"registry.data.strings": values}
    event.edges.append(Edge(event.subject, key.id, "set_value", "certain", [event.id], attrs))


_SYSMON_HANDLERS = {
    "1": _process_creation,
    "3": _network_connection,
    "11": _file_create,
    "13": _registry_value_set,
    "22": _dns_query,
}


def file_entity(host: str, path: str) -> Entity:
    """Build the file entity for a path on a host (id uses the lower-cased path).

    Args:
        host: Host name the file lives on.
        path: Full Windows path as logged.

    Returns:
        The file entity; Windows paths are case-insensitive, so the id is lower-cased.
    """
    return Entity(f"file:{host}:{path.lower()}", "file", path.rsplit("\\", 1)[-1],
                  {"file.path": path})


def _parse_query_results(value: str | None) -> list[str]:
    """Sysmon QueryResults ('type:  5 cname;::ffff:1.2.3.4;') -> ['1.2.3.4'].

    Non-address records (CNAME etc., written as 'type: N value') are skipped.
    """
    ips = []
    for item in (value or "").split(";"):
        item = item.strip()
        if not item or item.startswith("type:"):
            continue
        ips.append(item.removeprefix("::ffff:"))
    return ips


def _ip_entity(address: str) -> Entity:
    # IPs are global (no host part) so the same address joins across hosts.
    return Entity(f"ip:{address}", "ip", address)


def _add_process_fields(ecs: dict[str, Any], data: dict[str, str]) -> None:
    ecs["process.entity_id"] = data.get("processGuid")
    ecs["process.pid"] = _int(data.get("processId"))
    ecs["process.executable"] = data.get("image")


def _process_id(host: str, guid: str) -> str:
    return f"process:{host}:{guid}"


def _process_entity(host: str, guid: str, image: str | None) -> Entity:
    label = image.rsplit("\\", 1)[-1] if image else guid
    attrs = {"process.executable": image} if image else {}
    return Entity(_process_id(host, guid), "process", label, attrs)


def _unescape(value: Any) -> Any:
    """Collapse the doubled backslashes Wazuh writes in eventchannel data."""
    if isinstance(value, str):
        return value.replace("\\\\", "\\")
    return value


def _utc_time(value: str | None) -> str | None:
    """Sysmon UtcTime ('2026-12-15 03:00:00.100') -> ISO 8601 UTC ('2026-12-15T03:00:00.100Z')."""
    if not value:
        return None
    return value.replace(" ", "T") + "Z"


def _int(value: str | None) -> int | None:
    return int(value) if value and value.isdigit() else None
