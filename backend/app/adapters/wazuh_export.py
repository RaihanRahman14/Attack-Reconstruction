"""Export one incident window from the Wazuh Indexer into case files the app loads.

Usage (from backend/, with WAZUH_INDEXER_* set; see app/adapters/wazuh.py):

    .venv/Scripts/python -m app.adapters.wazuh_export --host WS01 \
        --start 2026-12-15T02:45:00Z --end 2026-12-15T03:30:00Z --out ../cases/ws01-demo

Writes archives.json, alerts.json and case.json (window + counts, no credentials) to --out.
--margin (default 15m) widens the receive-time query for late events; documents are then kept
by when they happened, not when Wazuh received them.
Then start the API with AM_CASE_FILE=<out>/archives.json AM_ALERTS_FILE=<out>/alerts.json.
"""

import argparse
import asyncio
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path

import httpx

from app.adapters.wazuh import (
    ALERTS_INDEX,
    ARCHIVES_INDEX,
    IndexerError,
    IndexerSettings,
    fetch_window,
    make_client,
)
from app.config import parse_duration

log = logging.getLogger(__name__)


def main(argv: list[str] | None = None, transport: httpx.AsyncBaseTransport | None = None) -> int:
    """Run the export.

    Args:
        argv: Command-line arguments (default: sys.argv[1:]).
        transport: HTTP transport override (tests only).

    Returns:
        Process exit code: 0 on success, 1 on an indexer or settings error.
    """
    args = _parse(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
    try:
        counts = asyncio.run(_export(args, transport))
    except IndexerError as error:
        log.error("export failed: %s", error)
        return 1
    log.info("exported %s to %s", counts, args.out)
    return 0


async def _export(args: argparse.Namespace, transport: httpx.AsyncBaseTransport | None) -> dict:
    settings = IndexerSettings.from_env()
    client = make_client(settings) if transport is None else httpx.AsyncClient(
        base_url=settings.url, transport=transport, auth=(settings.user, settings.password))
    margin = parse_duration(args.margin)
    async with client:
        archives = await fetch_window(client, ARCHIVES_INDEX, args.host, args.start, args.end,
                                      margin=margin)
        alerts = await fetch_window(client, ALERTS_INDEX, args.host, args.start, args.end,
                                    margin=margin)

    out: Path = args.out
    out.mkdir(parents=True, exist_ok=True)
    _write(out / "archives.json", archives)
    _write(out / "alerts.json", alerts)
    counts = {"archives": len(archives), "alerts": len(alerts)}
    _write(out / "case.json", {
        "host": args.host,
        "window": {"start": args.start.isoformat(), "end": args.end.isoformat()},
        "margin": args.margin,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "source": {"archives_index": ARCHIVES_INDEX, "alerts_index": ALERTS_INDEX},
        "counts": counts,
    })
    return counts


def _parse(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", required=True, help="Wazuh agent name, e.g. WS01")
    parser.add_argument("--start", required=True, type=_utc, help="window start, ISO 8601 UTC")
    parser.add_argument("--end", required=True, type=_utc, help="window end, ISO 8601 UTC")
    parser.add_argument("--out", required=True, type=Path, help="output case directory")
    parser.add_argument("--margin", default="15m", type=_duration,
                        help="extra receive time to query around the window, for events Wazuh "
                             "received late (default 15m); results are kept by event time")
    args = parser.parse_args(argv)
    if args.end <= args.start:
        parser.error("--end must be after --start")
    return args


def _duration(value: str) -> str:
    try:
        parse_duration(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from error
    return value


def _utc(value: str) -> datetime:
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        raise argparse.ArgumentTypeError(f"{value!r} has no timezone; add 'Z' for UTC")
    return moment.astimezone(timezone.utc)


def _write(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=1, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    sys.exit(main())
