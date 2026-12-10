"""Wazuh Indexer adapter: pull archived events and alerts for one host and time window.

Used by the export CLI (`python -m app.adapters.wazuh_export`). Connection settings come from
environment variables only (never from code or git):

    WAZUH_INDEXER_URL       e.g. https://10.0.0.10:9200
    WAZUH_INDEXER_USER      read-only user (lab/wazuh-setup-checklist.md §3.6)
    WAZUH_INDEXER_PASSWORD
    WAZUH_INDEXER_CA        path to the indexer's root CA (recommended), or
    WAZUH_INDEXER_VERIFY    "false" to skip TLS verification (lab only)
    WAZUH_INDEXER_TIMEOUT   seconds per request (default 30)
"""

import logging
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

import httpx

log = logging.getLogger(__name__)

ARCHIVES_INDEX = "wazuh-archives-*"
ALERTS_INDEX = "wazuh-alerts-*"
SCROLL_KEEP_ALIVE = "1m"


class IndexerError(Exception):
    """The Wazuh Indexer could not be reached or answered with an error."""


@dataclass(frozen=True)
class IndexerSettings:
    """How to reach the Wazuh Indexer."""

    url: str
    user: str
    password: str
    verify: bool | str = True  # True, False, or a CA bundle path
    timeout: float = 30.0

    @classmethod
    def from_env(cls) -> "IndexerSettings":
        """Read settings from WAZUH_INDEXER_* environment variables.

        Returns:
            The settings.

        Raises:
            IndexerError: If the URL, user or password variable is missing, or the timeout is
                not a positive number.
        """
        missing = [name for name in ("WAZUH_INDEXER_URL", "WAZUH_INDEXER_USER",
                                     "WAZUH_INDEXER_PASSWORD") if not os.environ.get(name)]
        if missing:
            raise IndexerError(f"missing environment variable(s): {', '.join(missing)}")
        verify: bool | str = os.environ.get("WAZUH_INDEXER_CA") or True
        if os.environ.get("WAZUH_INDEXER_VERIFY", "").lower() == "false":
            verify = False
        raw_timeout = os.environ.get("WAZUH_INDEXER_TIMEOUT", "30")
        try:
            timeout = float(raw_timeout)
        except ValueError:
            timeout = 0.0
        if timeout <= 0:
            raise IndexerError(f"WAZUH_INDEXER_TIMEOUT must be a positive number of seconds, "
                               f"got {raw_timeout!r}")
        return cls(
            url=os.environ["WAZUH_INDEXER_URL"],
            user=os.environ["WAZUH_INDEXER_USER"],
            password=os.environ["WAZUH_INDEXER_PASSWORD"],
            verify=verify,
            timeout=timeout,
        )


def make_client(settings: IndexerSettings) -> httpx.AsyncClient:
    """Create an HTTP client for the indexer (basic auth, TLS settings, timeout).

    Args:
        settings: Connection settings.

    Returns:
        An async client; use it with `async with`.
    """
    return httpx.AsyncClient(base_url=settings.url, auth=(settings.user, settings.password),
                             verify=settings.verify, timeout=settings.timeout)


async def fetch_window(
    client: httpx.AsyncClient,
    index: str,
    host: str,
    start: datetime,
    end: datetime,
    margin: timedelta = timedelta(0),
    page_size: int = 1000,
) -> list[dict[str, Any]]:
    """Fetch every document of one host that happened in [start, end], oldest received first.

    The indexer's `timestamp` is when Wazuh received a document, which can lag the event
    (agent buffering, a host that was offline). So the query widens the window by `margin`,
    and the result is filtered again on the event's own time (`data.win.system.systemTime`).
    Documents without an event time are judged by `timestamp`; documents with neither are kept.
    Uses the scroll API, so windows larger than one page are fetched completely.

    Args:
        client: Client from make_client (or a test client).
        index: Index pattern, e.g. ARCHIVES_INDEX or ALERTS_INDEX.
        host: Wazuh agent name (`agent.name`).
        start: Window start (timezone-aware).
        end: Window end (timezone-aware).
        margin: Extra receive time queried on both sides of the window.
        page_size: Documents per scroll page.

    Returns:
        The `_source` of every document in the window.

    Raises:
        IndexerError: On timeout, connection failure, an HTTP error status or a non-JSON answer.
    """
    body = {
        "size": page_size,
        "sort": [{"timestamp": "asc"}],
        "query": {"bool": {"filter": [
            {"term": {"agent.name": host}},
            {"range": {"timestamp": {"gte": _iso(start - margin), "lte": _iso(end + margin),
                                     "format": "strict_date_optional_time"}}},
        ]}},
    }
    page = await _call(client, "POST", f"/{index}/_search",
                       params={"scroll": SCROLL_KEEP_ALIVE}, json=body)
    docs: list[dict[str, Any]] = []
    scroll_id = page.get("_scroll_id")
    try:
        while hits := page.get("hits", {}).get("hits", []):
            docs.extend(hit["_source"] for hit in hits)
            if not scroll_id:
                break
            page = await _call(client, "POST", "/_search/scroll",
                               json={"scroll": SCROLL_KEEP_ALIVE, "scroll_id": scroll_id})
            scroll_id = page.get("_scroll_id", scroll_id)
    finally:
        if scroll_id:
            await _clear_scroll(client, scroll_id)
    inside = [doc for doc in docs if _in_window(doc, start, end)]
    log.info("fetched %d documents from %s for host %s (%d outside the event-time window)",
             len(inside), index, host, len(docs) - len(inside))
    return inside


def _in_window(doc: dict[str, Any], start: datetime, end: datetime) -> bool:
    system = (doc.get("data") or {}).get("win", {}).get("system") or {}
    moment = _parse_time(system.get("systemTime")) or _parse_time(doc.get("timestamp"))
    return moment is None or start <= moment <= end


_TIME = re.compile(r"^(?P<base>[^.]+?)(?:\.(?P<frac>\d+))?(?P<tz>Z|[+-]\d{2}:?\d{2})$")


def _parse_time(value: Any) -> datetime | None:
    """Parse Windows (7 fraction digits, Z) and Wazuh (+0000) timestamps; None if unreadable."""
    if not isinstance(value, str) or not (match := _TIME.match(value.strip())):
        return None
    fraction = (match["frac"] or "0")[:6].ljust(6, "0")
    zone = "+00:00" if match["tz"] == "Z" else match["tz"]
    try:
        return datetime.fromisoformat(f"{match['base']}.{fraction}{zone}")
    except ValueError:
        return None


async def _call(client: httpx.AsyncClient, method: str, url: str, **kwargs: Any) -> dict:
    try:
        response = await client.request(method, url, **kwargs)
    except httpx.TimeoutException as error:
        raise IndexerError(f"indexer request timed out ({method} {url})") from error
    except httpx.HTTPError as error:
        raise IndexerError(f"cannot reach the indexer ({method} {url}): "
                           f"{type(error).__name__}") from error
    if response.is_error:
        # Status and a short reason only; never echo request headers (credentials).
        raise IndexerError(f"indexer returned HTTP {response.status_code} for {method} {url}: "
                           f"{response.text[:200]}")
    try:
        return response.json()
    except ValueError as error:  # json.JSONDecodeError is a ValueError
        raise IndexerError(f"indexer answer to {method} {url} is not JSON "
                           f"(HTTP {response.status_code}): {response.text[:200]}") from error


async def _clear_scroll(client: httpx.AsyncClient, scroll_id: str) -> None:
    """Release the scroll context; failure only wastes indexer memory until it expires."""
    try:
        await client.request("DELETE", "/_search/scroll", json={"scroll_id": [scroll_id]})
    except httpx.HTTPError as error:
        log.warning("could not clear scroll context: %s", type(error).__name__)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace(
        "+00:00", "Z")
