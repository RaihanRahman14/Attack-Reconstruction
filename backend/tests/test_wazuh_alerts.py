from app.normalize.wazuh_event import normalize_wazuh_event
from app.seeds.wazuh_alerts import AttackTag, match_alerts

PS_START = "WS01:Microsoft-Windows-Sysmon/Operational:1001"
RUN_KEY_SET = "WS01:Microsoft-Windows-Sysmon/Operational:1005"


def test_alerts_join_their_archived_event_and_carry_rule_and_attack_tags(demo_chain, demo_alerts):
    events = [normalize_wazuh_event(doc) for doc in demo_chain]

    result = match_alerts(demo_alerts, events)

    seeds = {s.event_id: s for s in result.seeds}
    assert set(seeds) == {PS_START, RUN_KEY_SET}
    ps = seeds[PS_START]
    assert (ps.rule_id, ps.level, ps.description) == (
        "900101", 12, "PowerShell download cradle executed"
    )
    assert ps.attack == [
        AttackTag("T1059.001", "PowerShell", ("Execution", "Command and Control")),
        AttackTag("T1105", "Ingress Tool Transfer", ("Execution", "Command and Control")),
    ]


def test_alert_without_an_archived_event_is_reported_not_dropped(demo_chain, demo_alerts):
    events = [normalize_wazuh_event(doc) for doc in demo_chain]

    result = match_alerts(demo_alerts, events)

    assert [(a.rule_id, a.event_id) for a in result.unmatched] == [
        ("900199", "WS01:Microsoft-Windows-Sysmon/Operational:9999")
    ]
    assert result.unmatched[0].attack == []


def test_non_windows_alert_does_not_crash_and_is_reported(demo_chain):
    events = [normalize_wazuh_event(doc) for doc in demo_chain]
    sca_alert = {
        "timestamp": "2026-12-15T05:00:00.000+0000", "id": "1765774800.7",
        "agent": {"id": "001", "name": "WS01"}, "location": "sca",
        "rule": {"id": "19007", "level": 7, "description": "SCA summary"},
    }

    result = match_alerts([sca_alert], events)

    assert result.seeds == []
    assert [(a.rule_id, a.event_id) for a in result.unmatched] == [("19007", "WS01:wazuh:1765774800.7")]
