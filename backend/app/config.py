"""Load analyst-tunable settings from config/correlation.yaml and config/pruning.yaml."""

import re
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path

import yaml

_DURATION = re.compile(r"^(\d+)\s*([smhd])$")
_UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}


@dataclass(frozen=True)
class MapConfig:
    """Traversal limits and pruning rules used to build one attack map."""

    max_hops: int = 6
    window_before: timedelta = timedelta(hours=24)
    window_after: timedelta = timedelta(hours=24)
    max_nodes: int = 500
    file_exec_max_delay: timedelta = timedelta(hours=24)
    boundary_processes: frozenset[str] = field(default_factory=frozenset)


def parse_duration(value: str) -> timedelta:
    """Parse a duration such as '24h', '5s', '30m' or '7d'.

    Args:
        value: Number followed by one unit letter (s, m, h, d).

    Returns:
        The duration as a timedelta.

    Raises:
        ValueError: If the value does not match the format.
    """
    match = _DURATION.match(str(value).strip())
    if not match:
        raise ValueError(f"invalid duration: {value!r} (expected e.g. '24h', '5s')")
    return timedelta(**{_UNITS[match.group(2)]: int(match.group(1))})


def load_config(config_dir: Path) -> MapConfig:
    """Read correlation.yaml and pruning.yaml from a config directory.

    Args:
        config_dir: Directory holding correlation.yaml and pruning.yaml.

    Returns:
        The combined map configuration.

    Raises:
        FileNotFoundError: If either file is missing.
        ValueError: If a duration is malformed or an unsupported traversal direction is set.
    """
    correlation = yaml.safe_load((config_dir / "correlation.yaml").read_text(encoding="utf-8"))
    pruning = yaml.safe_load((config_dir / "pruning.yaml").read_text(encoding="utf-8"))

    traversal = correlation["traversal"]
    if traversal.get("direction", "both") != "both":
        raise ValueError("only traversal.direction 'both' is implemented")
    window = traversal["time_window"]
    return MapConfig(
        max_hops=int(traversal["max_hops"]),
        window_before=parse_duration(window["before"]),
        window_after=parse_duration(window["after"]),
        max_nodes=int(traversal["max_nodes"]),
        file_exec_max_delay=parse_duration(correlation["inferred_matching"]["file_exec_max_delay"]),
        boundary_processes=frozenset(p.lower() for p in pruning.get("boundary_processes", [])),
    )
