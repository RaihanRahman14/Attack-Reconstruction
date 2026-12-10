import json
from collections.abc import Callable
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(scope="session")
def demo_chain() -> list[dict]:
    """Hand-made Wazuh archive documents for the demo chain (see fixtures/wazuh/README.md)."""
    return json.loads((FIXTURES / "wazuh" / "demo_chain.json").read_text(encoding="utf-8"))


@pytest.fixture(scope="session")
def demo_alerts() -> list[dict]:
    """Hand-made Wazuh alert documents for the demo chain (see fixtures/wazuh/README.md)."""
    return json.loads((FIXTURES / "wazuh" / "demo_alerts.json").read_text(encoding="utf-8"))


@pytest.fixture
def record(demo_chain: list[dict]) -> Callable[[str], dict]:
    """Look up one archive document by its Windows EventRecordID."""

    def _get(record_id: str) -> dict:
        for doc in demo_chain:
            if doc["data"]["win"]["system"]["eventRecordID"] == record_id:
                return doc
        raise KeyError(record_id)

    return _get
