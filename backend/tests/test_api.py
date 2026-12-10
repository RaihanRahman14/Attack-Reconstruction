from pathlib import Path

from fastapi.testclient import TestClient

from app.api.main import CaseSource, create_app

FIXTURES = Path(__file__).parent / "fixtures" / "wazuh"
CONFIG_DIR = Path(__file__).parents[2] / "config"
SEED = "WS01:Microsoft-Windows-Sysmon/Operational:1001"
PS = "process:WS01:{a1a1a1a1-0001-0000-0000-000000000001}"


def make_client() -> TestClient:
    case = CaseSource(archives=FIXTURES / "demo_chain.json", alerts=FIXTURES / "demo_alerts.json")
    return TestClient(create_app({"demo": case}, CONFIG_DIR))


def test_map_endpoint_returns_a_graph_the_frontend_can_render():
    client = make_client()

    response = client.post("/api/cases/demo/map", json={"seed_event_id": SEED, "max_hops": 1})

    assert response.status_code == 200
    body = response.json()
    nodes = {n["id"]: n for n in body["nodes"]}
    assert nodes[PS]["seed"] is True
    assert nodes[PS]["label"] == "powershell.exe"
    assert nodes[PS]["attack"][0] == {
        "technique_id": "T1059.001", "technique": "PowerShell",
        "tactics": ["Execution", "Command and Control"],
    }
    assert nodes[PS]["alerts"] == ["900101", "900113"]
    assert len(nodes) == 6  # max_hops from the request overrides the YAML default
    edge = next(e for e in body["edges"] if e["relation"] == "connected_to")
    assert {"source", "target", "confidence", "count", "event_ids"} <= edge.keys()
    assert body["truncated"] is False

    event = client.get(f"/api/cases/demo/events/{edge['event_ids'][0]}").json()
    assert event["raw"]["data"]["win"]["system"]["eventID"] == "3"


def test_map_request_can_expand_a_hidden_node():
    client = make_client()
    ip = "ip:203.0.113.5"

    before = client.post("/api/cases/demo/map", json={"seed_event_id": SEED}).json()
    after = client.post("/api/cases/demo/map",
                        json={"seed_event_id": SEED, "expand": [ip]}).json()

    assert next(n for n in before["nodes"] if n["id"] == ip)["hidden_neighbors"] == 1
    assert len(after["nodes"]) == len(before["nodes"]) + 1  # msedge.exe now shown


def test_config_endpoint_gives_the_ui_the_yaml_defaults_and_the_request_limits():
    body = make_client().get("/api/config").json()

    # Values from config/correlation.yaml; limits from MapRequest validation.
    assert body["defaults"] == {"max_hops": 6, "max_nodes": 500,
                                "window_before": "24h", "window_after": "24h"}
    assert body["limits"] == {"max_hops": 50, "max_nodes": 10_000}


def test_seeds_endpoint_lists_alert_seeds_and_reports_unmatched_alerts():
    body = make_client().get("/api/cases/demo/seeds").json()

    assert [(s["event_id"], s["rule_id"], s["level"]) for s in body["seeds"]] == [
        (SEED, "900101", 12),
        ("WS01:Microsoft-Windows-Sysmon/Operational:1005", "900113", 10),
    ]
    assert [a["rule_id"] for a in body["unmatched"]] == ["900199"]
