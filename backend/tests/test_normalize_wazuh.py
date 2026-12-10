from app.normalize.wazuh_event import normalize_wazuh_event

PS_GUID = "{a1a1a1a1-0001-0000-0000-000000000001}"
EXPLORER_GUID = "{e0e0e0e0-0001-0000-0000-000000000001}"
PS = f"process:WS01:{PS_GUID}"
EXPLORER = f"process:WS01:{EXPLORER_GUID}"


def test_process_creation_maps_to_ecs_and_a_certain_spawned_edge(record):
    doc = record("1001")

    event = normalize_wazuh_event(doc)

    assert event.id == "WS01:Microsoft-Windows-Sysmon/Operational:1001"
    assert event.ecs["@timestamp"] == "2026-12-15T03:00:00.100Z"
    assert event.ecs["event.ingested"] == "2026-12-15T03:00:00.250+0000"
    assert event.ecs["event.code"] == "1"
    assert event.ecs["host.name"] == "WS01.lab.local"  # Windows `Computer` (ARCHITECTURE §3.1)
    assert event.ecs["agent.name"] == "WS01"  # Wazuh agent: used in entity ids and alert joins
    assert event.ecs["process.entity_id"] == PS_GUID
    assert event.ecs["process.pid"] == 4242
    assert event.ecs["process.parent.entity_id"] == EXPLORER_GUID
    assert event.ecs["user.name"] == "alice"
    assert event.ecs["user.domain"] == "LAB"
    assert event.ecs["winlog.logon.id"] == "0x5a3c1"
    # Wazuh doubles backslashes in eventchannel data; ECS values hold the real path.
    assert event.ecs["process.executable"] == (
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
    )
    assert event.ecs["process.parent.executable"] == r"C:\Windows\explorer.exe"
    assert event.ecs["process.hash.sha256"] == "aaaa" + "0" * 59 + "1"
    assert event.ecs["process.pe.imphash"] == "bbbb" + "0" * 27 + "1"  # ECS: not a hash.* field
    assert "process.hash.imphash" not in event.ecs
    assert event.raw is doc

    assert event.subject == PS
    entities = {e.id: e for e in event.entities}
    assert entities[PS].type == "process"
    assert entities[PS].label == "powershell.exe"
    assert entities[EXPLORER].label == "explorer.exe"
    # Entity attributes use ECS field names too (ARCHITECTURE §3.1).
    assert entities[EXPLORER].attrs == {"process.executable": r"C:\Windows\explorer.exe"}
    assert [(e.source, e.relation, e.target, e.confidence) for e in event.edges] == [
        (EXPLORER, "spawned", PS, "certain")
    ]


def test_network_connection_links_process_to_destination_ip(record):
    event = normalize_wazuh_event(record("1003"))

    assert event.ecs["source.ip"] == "10.0.0.21"
    assert event.ecs["source.port"] == 50100
    assert event.ecs["destination.ip"] == "203.0.113.5"
    assert event.ecs["destination.port"] == 443
    assert event.ecs["network.transport"] == "tcp"
    assert event.subject == PS
    assert "ip:203.0.113.5" in {e.id for e in event.entities}
    [edge] = event.edges
    assert (edge.source, edge.relation, edge.target, edge.confidence) == (
        PS, "connected_to", "ip:203.0.113.5", "certain"
    )
    assert edge.attrs == {"destination.port": 443, "network.transport": "tcp"}


def test_dns_query_links_process_to_domain_and_domain_to_resolved_ips(record):
    event = normalize_wazuh_event(record("1002"))

    assert event.ecs["dns.question.name"] == "evil.example"
    assert event.ecs["dns.resolved_ip"] == ["203.0.113.5"]
    assert [(e.source, e.relation, e.target, e.confidence) for e in event.edges] == [
        (PS, "resolved", "domain:evil.example", "certain"),
        ("domain:evil.example", "resolves_to", "ip:203.0.113.5", "certain"),
    ]


def test_dns_results_skip_record_types_and_strip_ipv4_mapped_prefix(record):
    doc = record("1002")
    eventdata = {**doc["data"]["win"]["eventdata"],
                 "queryResults": "type:  5 cdn.evil.example;::ffff:203.0.113.5;::ffff:203.0.113.6;"}
    doc = {**doc, "data": {"win": {**doc["data"]["win"], "eventdata": eventdata}}}

    event = normalize_wazuh_event(doc)

    assert event.ecs["dns.resolved_ip"] == ["203.0.113.5", "203.0.113.6"]


UPD_PATH = r"C:\Users\alice\AppData\Roaming\upd.exe"
UPD_FILE = r"file:WS01:c:\users\alice\appdata\roaming\upd.exe"


def test_file_create_links_process_to_file_keyed_by_lower_cased_path(record):
    event = normalize_wazuh_event(record("1004"))

    assert event.ecs["file.path"] == UPD_PATH
    entities = {e.id: e for e in event.entities}
    assert entities[UPD_FILE].label == "upd.exe"
    assert entities[UPD_FILE].attrs == {"file.path": UPD_PATH}
    assert [(e.source, e.relation, e.target, e.confidence) for e in event.edges] == [
        (PS, "wrote", UPD_FILE, "certain")
    ]


def test_registry_value_set_links_process_to_key_and_keeps_the_value(record):
    event = normalize_wazuh_event(record("1005"))

    key_path = r"HKU\S-1-5-21-1000\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
    key_id = f"registry_key:WS01:{key_path.lower()}"
    assert event.ecs["registry.path"] == key_path
    assert event.ecs["registry.data.strings"] == [UPD_PATH]
    [key] = [e for e in event.entities if e.id == key_id]
    assert key.attrs == {"registry.path": key_path}
    [edge] = event.edges
    assert (edge.source, edge.relation, edge.target, edge.confidence) == (
        PS, "set_value", key_id, "certain"
    )
    assert edge.attrs == {"registry.data.strings": [UPD_PATH]}


SYSCHECK_DOC = {
    "timestamp": "2026-12-15T03:04:00.000+0000",
    "id": "1765767840.5555",
    "agent": {"id": "001", "name": "WS01"},
    "location": "syscheck",
    "decoder": {"name": "syscheck_integrity_changed"},
    "syscheck": {"path": "c:\\windows\\system32\\drivers\\etc\\hosts", "event": "modified"},
}


def test_non_windows_document_is_kept_with_its_raw_log_instead_of_crashing():
    event = normalize_wazuh_event(SYSCHECK_DOC)

    assert event.id == "WS01:wazuh:1765767840.5555"
    assert event.raw is SYSCHECK_DOC
    assert event.ecs["@timestamp"] == "2026-12-15T03:04:00.000+0000"
    assert event.ecs["event.module"] == "syscheck"
    assert event.subject is None and event.entities == [] and event.edges == []


def test_unmapped_event_type_keeps_raw_log_and_base_fields_without_graph_pieces(record):
    doc = record("1012")

    event = normalize_wazuh_event(doc)

    assert event.raw is doc
    assert event.ecs["event.code"] == "5"
    assert event.ecs["@timestamp"] == "2026-12-15T03:10:00.000Z"
    assert event.entities == [] and event.edges == []
