"""End-to-end: --kev-feed enriches vulnerabilities and SCR-KEV fires."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.query_service import QueryService
from appsec_kg.application.scoring_service import ScoringService

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
KEV = Path(__file__).resolve().parents[1] / "fixtures" / "kev_demo.json"


def test_kev_enrichment_flags_matching_vulnerabilities() -> None:
    bundle = IngestService().ingest(DEMO, kev_feed_path=KEV)
    by_cve = {v.cve_id: v for v in bundle.vulnerabilities if v.cve_id}
    log4j = by_cve.get("CVE-2021-44999")
    assert log4j is not None and log4j.kev_listed is True
    assert log4j.kev_added_at is not None
    assert log4j.kev_ransomware_use is True


def test_scr_kev_fires_with_internet_weight() -> None:
    bundle = IngestService().ingest(DEMO, kev_feed_path=KEV)
    graph = GraphService().build(bundle)
    scores = ScoringService().score_applications(graph)
    kev_factors = [
        factor for s in scores for factor in s.negative_factors if factor.rule_id == "SCR-KEV"
    ]
    assert kev_factors, "expected at least one SCR-KEV factor when KEV feed is supplied"
    # The internet-facing weight is the more aggressive one (-25); confirm we see it.
    assert any(f.impact == -25 for f in kev_factors)


def test_kev_exposed_applications_query_lists_rows() -> None:
    bundle = IngestService().ingest(DEMO, kev_feed_path=KEV)
    graph = GraphService().build(bundle)
    result = QueryService().run(graph, "kev-exposed-applications")
    assert result.rows, "expected at least one row in kev-exposed-applications"
    row = result.rows[0]
    assert row["cve"].startswith("CVE-")
    assert row["kev_added_at"]
