"""End-to-end: demo workspace VEX file suppresses CVE-2020-11023 from scoring."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.query_service import QueryService
from appsec_kg.application.scoring_service import ScoringService

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def test_vex_statement_loaded_and_linked() -> None:
    bundle = IngestService().ingest(DEMO)
    assert any(v.state.value == "not_affected" for v in bundle.vex_statements)
    # Edge present in bundle relationships.
    assert any(rel.type.value == "vex_affects_vulnerability" for rel in bundle.relationships)


def test_vex_suppression_adds_bonus_factor() -> None:
    bundle = IngestService().ingest(DEMO)
    graph = GraphService().build(bundle)
    scores = ScoringService().score_applications(graph)
    bonuses = [
        f.rule_id for s in scores for f in s.positive_factors if f.rule_id == "SCR-BONUS-VEX"
    ]
    assert bonuses, "expected at least one SCR-BONUS-VEX factor"


def test_vex_suppressed_query_returns_rows() -> None:
    bundle = IngestService().ingest(DEMO)
    graph = GraphService().build(bundle)
    result = QueryService().run(graph, "vex-suppressed-vulnerabilities")
    assert result.rows, "expected at least one suppressed vulnerability in the demo"
    row = result.rows[0]
    assert row["state"] in ("not_affected", "fixed")
    assert row["format"] in ("cyclonedx_vex", "openvex")
