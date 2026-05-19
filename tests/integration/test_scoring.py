"""Integration tests for the scoring engine against the demo workspace."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _scores():
    bundle = IngestService().ingest(DEMO_WORKSPACE)
    graph = GraphService().build(bundle)
    # Pin "now" so expired-exception logic behaves identically across machines.
    return ScoringService(now=datetime(2026, 4, 24, tzinfo=UTC)).score_applications(graph)


def test_scores_cover_all_applications() -> None:
    scores = _scores()
    ids = {s.application_id for s in scores}
    assert ids == {"app:payments-api", "app:admin-portal", "app:marketing-site"}


def test_each_score_is_in_range_and_has_grade() -> None:
    for s in _scores():
        assert 0 <= s.score() <= 100
        assert s.grade() in {"A", "B", "C", "D", "F"}


def test_scores_are_deterministic() -> None:
    first = {s.application_id: s.score() for s in _scores()}
    second = {s.application_id: s.score() for s in _scores()}
    assert first == second


def test_payments_api_has_critical_finding_penalty() -> None:
    scores = {s.application_id: s for s in _scores()}
    payments = scores["app:payments-api"]
    rules = {f.rule_id for f in payments.negative_factors}
    assert "SCR-001" in rules  # open critical finding
    assert "SCR-003" in rules  # internet-facing critical dep
    # Has a threat model -> bonus present
    assert any(f.rule_id == "SCR-BONUS-TM" for f in payments.positive_factors)


def test_admin_portal_has_missing_sbom_and_tm_penalties() -> None:
    scores = {s.application_id: s for s in _scores()}
    admin = scores["app:admin-portal"]
    rules = {f.rule_id for f in admin.negative_factors}
    assert "SCR-005" in rules  # pipeline without SBOM on a high-criticality app
    assert "SCR-007" in rules  # no threat model


def test_every_factor_has_rule_id_description_and_impact() -> None:
    for score in _scores():
        for f in list(score.positive_factors) + list(score.negative_factors):
            assert f.rule_id
            assert f.description
            assert isinstance(f.impact, int)
