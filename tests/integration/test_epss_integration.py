"""End-to-end test: --epss-feed enriches vulnerabilities and SCR-EPSS fires."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
EPSS_CSV = Path(__file__).resolve().parents[1] / "fixtures" / "epss_demo.csv"


def test_epss_enrichment_populates_vulnerability_fields() -> None:
    bundle = IngestService().ingest(DEMO, epss_feed_path=EPSS_CSV)
    by_cve = {v.cve_id: v for v in bundle.vulnerabilities if v.cve_id}
    enriched = by_cve.get("CVE-2021-44999")
    assert enriched is not None
    assert enriched.epss_score == 0.9211
    assert enriched.epss_percentile == 0.9941
    assert enriched.epss_observed_at is not None


def test_scr_epss_fires_for_high_epss_dependency() -> None:
    bundle = IngestService().ingest(DEMO, epss_feed_path=EPSS_CSV)
    graph = GraphService().build(bundle)
    scores = ScoringService().score_applications(graph)
    found_epss_rules = [
        factor.rule_id
        for s in scores
        for factor in s.negative_factors
        if factor.rule_id == "SCR-EPSS"
    ]
    assert found_epss_rules, "expected at least one SCR-EPSS factor when EPSS feed is supplied"


def test_no_epss_feed_means_no_scr_epss_factor() -> None:
    bundle = IngestService().ingest(DEMO)
    graph = GraphService().build(bundle)
    scores = ScoringService().score_applications(graph)
    found_epss_rules = [
        factor.rule_id
        for s in scores
        for factor in s.negative_factors
        if factor.rule_id == "SCR-EPSS"
    ]
    assert not found_epss_rules
