"""Task 10 — the synthetic connector.healthcheck event is excluded from the
Sentinel content, so the CLI's pipe check never shows as a finding or tile."""

import json
from pathlib import Path

CONTENT = Path(__file__).resolve().parents[2] / "sentinel-content"
TABLE = "AISecurityEvents_CL"
EXCL = "connector.healthcheck"


def _queries(obj):
    """Yield every KQL string in the portal dashboard (tile queries live under
    the ``Query`` key; the workbook-style ``query`` key is matched too)."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key in ("Query", "query") and isinstance(value, str):
                yield value
            else:
                yield from _queries(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _queries(item)


def test_healthcheck_excluded_from_dashboard_tiles():
    dashboard = json.loads((CONTENT / "dashboard.json").read_text())
    table_queries = [q for q in _queries(dashboard) if TABLE in q]
    assert table_queries, "expected dashboard tiles querying AISecurityEvents_CL"
    for q in table_queries:
        assert EXCL in q, f"tile query does not exclude the health-check event:\n{q}"


def test_healthcheck_excluded_from_analytic_rules():
    for rule in sorted((CONTENT / "analytic-rules").glob("*.json")):
        q = json.loads(rule.read_text())["properties"]["query"]
        assert EXCL in q, f"{rule.name} does not exclude the health-check event"
