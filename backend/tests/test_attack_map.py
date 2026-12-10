from dataclasses import replace
from datetime import timedelta
from pathlib import Path

import pytest

from app.config import load_config
from app.correlate.attack_map import build_attack_map
from app.normalize.wazuh_event import normalize_wazuh_event
from app.seeds.wazuh_alerts import match_alerts

CONFIG_DIR = Path(__file__).parents[2] / "config"

PS = "process:WS01:{a1a1a1a1-0001-0000-0000-000000000001}"
EXPLORER = "process:WS01:{e0e0e0e0-0001-0000-0000-000000000001}"
UPD = "process:WS01:{b2b2b2b2-0001-0000-0000-000000000001}"
NOTEPAD = "process:WS01:{a0a0a0a0-0009-0000-0000-000000000001}"
SVCHOST = "process:WS01:{5e5e5e5e-0001-0000-0000-000000000001}"
UPD_FILE = r"file:WS01:c:\users\alice\appdata\roaming\upd.exe"
RUN_KEY = (r"registry_key:WS01:hku\s-1-5-21-1000\software\microsoft\windows"
           r"\currentversion\run\updater")
SEED = "WS01:Microsoft-Windows-Sysmon/Operational:1001"


@pytest.fixture
def events(demo_chain):
    return [normalize_wazuh_event(doc) for doc in demo_chain]


@pytest.fixture
def config():
    return load_config(CONFIG_DIR)


def test_map_from_powershell_seed_contains_the_chain_and_not_the_noise(events, config):
    attack_map = build_attack_map(events, SEED, config)

    assert attack_map.seed == PS
    assert set(attack_map.nodes) == {
        PS, EXPLORER, UPD, "domain:evil.example", "ip:203.0.113.5", UPD_FILE, RUN_KEY,
    }
    assert attack_map.nodes[PS].seed is True
    assert attack_map.truncated is False


def test_alert_attack_tags_and_rule_ids_are_attached_to_the_acting_process(
    events, config, demo_alerts
):
    alerts = match_alerts(demo_alerts, events).seeds

    attack_map = build_attack_map(events, SEED, config, alerts=alerts)

    ps = attack_map.nodes[PS]
    assert [t.technique_id for t in ps.attack] == ["T1059.001", "T1105", "T1547.001"]
    assert ps.alerts == ["900101", "900113"]
    assert attack_map.nodes[UPD].attack == [] and attack_map.nodes[UPD].alerts == []


def test_boundary_process_is_shown_but_not_expanded_and_counts_hidden_neighbours(events, config):
    attack_map = build_attack_map(events, SEED, config)

    explorer = attack_map.nodes[EXPLORER]
    assert explorer.boundary is True
    assert NOTEPAD not in attack_map.nodes
    assert explorer.hidden_neighbors == 1  # notepad.exe: hidden, expandable later


def test_file_written_then_executed_is_linked_by_an_inferred_executed_edge(events, config):
    attack_map = build_attack_map(events, SEED, config)

    edges = {(e.source, e.relation, e.target): e for e in attack_map.edges}
    executed = edges[(UPD, "executed", UPD_FILE)]
    assert executed.confidence == "inferred"
    assert executed.count == 1  # one inference; the two events are its evidence, not repeats
    assert set(executed.event_ids) == {
        "WS01:Microsoft-Windows-Sysmon/Operational:1004",  # file written
        "WS01:Microsoft-Windows-Sysmon/Operational:1006",  # process started from it
    }
    assert edges[(PS, "wrote", UPD_FILE)].confidence == "certain"


def test_no_executed_edge_when_the_write_is_older_than_the_allowed_delay(events, config):
    # upd.exe was written at 03:00:02 and started at 03:05:00 (about 5 minutes later).
    attack_map = build_attack_map(events, SEED, replace(config,
                                                         file_exec_max_delay=timedelta(minutes=1)))

    assert not [e for e in attack_map.edges if e.relation == "executed"]


def test_repeated_identical_connections_collapse_into_one_edge_with_a_count(events, config):
    attack_map = build_attack_map(events, SEED, config)

    [edge] = [e for e in attack_map.edges
              if (e.source, e.relation, e.target) == (UPD, "connected_to", "ip:203.0.113.5")]
    assert edge.count == 2


def test_events_outside_the_time_window_are_left_out_until_the_window_grows(events, config):
    default_map = build_attack_map(events, SEED, config)
    wide_map = build_attack_map(events, SEED, replace(config, window_after=timedelta(hours=72)))

    assert "ip:198.51.100.7" not in default_map.nodes  # connection 2 days after the seed
    assert "ip:198.51.100.7" in wide_map.nodes


def test_max_hops_limits_the_map_to_the_seed_neighbourhood(events, config):
    attack_map = build_attack_map(events, SEED, replace(config, max_hops=1))

    assert set(attack_map.nodes) == {
        PS, EXPLORER, "domain:evil.example", "ip:203.0.113.5", UPD_FILE, RUN_KEY,
    }


def test_max_nodes_stops_the_traversal_and_marks_the_map_truncated(events, config):
    attack_map = build_attack_map(events, SEED, replace(config, max_nodes=3))

    assert len(attack_map.nodes) == 3
    assert PS in attack_map.nodes
    assert attack_map.truncated is True
