import json
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.adapters.wazuh_export import main
from app.api.main import CaseSource, create_app

CONFIG_DIR = Path(__file__).parents[2] / "config"


def fake_indexer(archives: list[dict], alerts: list[dict]) -> httpx.MockTransport:
    """One page per index, then an empty scroll page."""
    served: set[str] = set()

    def handle(request: httpx.Request) -> httpx.Response:
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        if request.url.path.endswith("/_search/scroll"):
            return httpx.Response(200, json={"_scroll_id": "x", "hits": {"hits": []}})
        name = "alerts" if "alerts" in request.url.path else "archives"
        docs = (alerts if name == "alerts" else archives) if name not in served else []
        served.add(name)
        return httpx.Response(200, json={"_scroll_id": name,
                                         "hits": {"hits": [{"_source": d} for d in docs]}})

    return httpx.MockTransport(handle)


def test_export_writes_case_files_the_app_can_load(tmp_path, monkeypatch, demo_chain, demo_alerts):
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://indexer:9200")
    monkeypatch.setenv("WAZUH_INDEXER_USER", "reader")
    monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "s3cret")
    out = tmp_path / "case-ws01"

    code = main(["--host", "WS01", "--start", "2026-12-15T02:45:00Z",
                 "--end", "2026-12-15T03:30:00Z", "--out", str(out)],
                transport=fake_indexer(demo_chain, demo_alerts))

    assert code == 0
    manifest = json.loads((out / "case.json").read_text(encoding="utf-8"))
    assert manifest["host"] == "WS01"
    assert manifest["margin"] == "15m"  # default receive-time margin
    # The 17 Dec event and the 04:00 alert happened outside the window and are left out.
    assert manifest["counts"] == {"archives": 12, "alerts": 2}
    assert "s3cret" not in (out / "case.json").read_text(encoding="utf-8")

    app = create_app({"x": CaseSource(out / "archives.json", out / "alerts.json")}, CONFIG_DIR)
    [case] = TestClient(app).get("/api/cases").json()
    assert case == {"id": "x", "events": 12, "alerts": 2}


def test_bad_timeout_setting_exits_with_an_error_not_a_traceback(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://indexer:9200")
    monkeypatch.setenv("WAZUH_INDEXER_USER", "reader")
    monkeypatch.setenv("WAZUH_INDEXER_PASSWORD", "s3cret")
    monkeypatch.setenv("WAZUH_INDEXER_TIMEOUT", "thirty")

    code = main(["--host", "WS01", "--start", "2026-12-15T02:45:00Z",
                 "--end", "2026-12-15T03:30:00Z", "--out", str(tmp_path / "c")],
                transport=fake_indexer([], []))

    assert code == 1
    assert "WAZUH_INDEXER_TIMEOUT" in caplog.text
