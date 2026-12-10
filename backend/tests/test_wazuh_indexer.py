import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.adapters.wazuh import IndexerError, fetch_window

START = datetime(2026, 12, 15, 2, 45, tzinfo=timezone.utc)
END = datetime(2026, 12, 15, 3, 30, tzinfo=timezone.utc)


@pytest.fixture
def anyio_backend():
    return "asyncio"


class FakeIndexer:
    """Stands in for the Wazuh Indexer's scroll API at the HTTP boundary."""

    def __init__(self, pages: list[list[dict]]):
        self.pages = pages
        self.requests: list[httpx.Request] = []

    def handle(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.method == "DELETE":
            return httpx.Response(200, json={"succeeded": True})
        page = self.pages.pop(0) if self.pages else []
        hits = [{"_id": str(i), "_source": doc} for i, doc in enumerate(page)]
        return httpx.Response(200, json={"_scroll_id": "scroll-1", "hits": {"hits": hits}})


def client_for(handler) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.MockTransport(handler),
                             base_url="https://indexer:9200")


@pytest.mark.anyio
async def test_fetch_window_queries_one_host_and_time_range_and_follows_the_scroll():
    indexer = FakeIndexer([[{"n": 1}, {"n": 2}], [{"n": 3}], []])

    async with client_for(indexer.handle) as client:
        docs = await fetch_window(client, "wazuh-archives-*", "WS01", START, END)

    assert docs == [{"n": 1}, {"n": 2}, {"n": 3}]
    first = indexer.requests[0]
    assert first.url.path == "/wazuh-archives-*/_search"
    assert first.url.params["scroll"] == "1m"
    body = json.loads(first.content)
    assert body["sort"] == [{"timestamp": "asc"}]
    filters = body["query"]["bool"]["filter"]
    assert {"term": {"agent.name": "WS01"}} in filters
    assert {"range": {"timestamp": {
        "gte": "2026-12-15T02:45:00.000Z", "lte": "2026-12-15T03:30:00.000Z",
        "format": "strict_date_optional_time"}}} in filters
    assert [r.url.path for r in indexer.requests[1:3]] == ["/_search/scroll"] * 2
    assert indexer.requests[-1].method == "DELETE"  # scroll context released


def win_doc(name: str, event_time: str, received: str) -> dict:
    return {"name": name, "timestamp": received,
            "data": {"win": {"system": {"systemTime": event_time}}}}


@pytest.mark.anyio
async def test_margin_catches_late_events_and_the_window_is_applied_to_event_time():
    # `timestamp` is when Wazuh received the event; the window is about when it happened.
    indexer = FakeIndexer([[
        win_doc("late but inside", "2026-12-15T03:29:59.9000000Z", "2026-12-15T03:36:00.000+0000"),
        win_doc("received inside, happened before", "2026-12-15T02:40:00.0000000Z",
                "2026-12-15T02:46:00.000+0000"),
        {"name": "non-windows inside", "timestamp": "2026-12-15T03:10:00.000+0000"},
        {"name": "non-windows in margin only", "timestamp": "2026-12-15T03:40:00.000+0000"},
    ], []])

    async with client_for(indexer.handle) as client:
        docs = await fetch_window(client, "wazuh-archives-*", "WS01", START, END,
                                  margin=timedelta(minutes=15))

    assert [d["name"] for d in docs] == ["late but inside", "non-windows inside"]
    query_range = json.loads(indexer.requests[0].content)["query"]["bool"]["filter"][1]["range"]
    assert (query_range["timestamp"]["gte"], query_range["timestamp"]["lte"]) == (
        "2026-12-15T02:30:00.000Z", "2026-12-15T03:45:00.000Z")


@pytest.mark.anyio
async def test_non_json_answer_becomes_an_indexer_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>proxy error</html>")

    async with client_for(handler) as client:
        with pytest.raises(IndexerError, match="not JSON"):
            await fetch_window(client, "wazuh-archives-*", "WS01", START, END)


@pytest.mark.anyio
async def test_timeout_becomes_a_clear_indexer_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    async with client_for(handler) as client:
        with pytest.raises(IndexerError, match="timed out"):
            await fetch_window(client, "wazuh-archives-*", "WS01", START, END)


@pytest.mark.anyio
async def test_http_error_reports_the_status_without_echoing_credentials():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "Unauthorized"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler),
                               base_url="https://indexer:9200", auth=("reader", "s3cret"))
    async with client:
        with pytest.raises(IndexerError, match="401") as caught:
            await fetch_window(client, "wazuh-archives-*", "WS01", START, END)
    assert "s3cret" not in str(caught.value)
