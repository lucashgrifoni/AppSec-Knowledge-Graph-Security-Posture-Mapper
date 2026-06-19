"""Integration tests for grouped scoring (`score --by <dimension>`) over the demo workspace."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import (
    GROUP_DIMENSIONS,
    ScoringService,
    group_scores,
)

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _graph_and_scores():
    bundle = IngestService().ingest(DEMO_WORKSPACE)
    graph = GraphService().build(bundle)
    scores = ScoringService(now=datetime(2026, 4, 24, tzinfo=UTC)).score_applications(graph)
    return graph, scores


@pytest.mark.parametrize("dimension", GROUP_DIMENSIONS)
def test_group_scores_structure_is_valid(dimension: str) -> None:
    graph, scores = _graph_and_scores()
    groups = group_scores(graph, scores, dimension)
    assert groups, f"no groups produced for {dimension}"
    for g in groups:
        assert g.dimension == dimension
        assert g.app_count >= 1
        assert g.worst_grade in {"A", "B", "C", "D", "F"}
        assert 0 <= g.min_score <= g.average_score <= g.max_score <= 100
        assert len(g.application_ids) == g.app_count


@pytest.mark.parametrize("dimension", ["owner", "exposure", "criticality"])
def test_single_value_dimensions_partition_every_app(dimension: str) -> None:
    # owner/exposure/criticality assign each app to exactly one bucket
    graph, scores = _graph_and_scores()
    groups = group_scores(graph, scores, dimension)
    assert sum(g.app_count for g in groups) == len(scores)


def test_group_by_exposure_has_internet_facing() -> None:
    graph, scores = _graph_and_scores()
    keys = {g.group_key for g in group_scores(graph, scores, "exposure")}
    assert "internet_facing" in keys


def test_groups_sorted_worst_first() -> None:
    graph, scores = _graph_and_scores()
    groups = group_scores(graph, scores, "exposure")
    mins = [g.min_score for g in groups]
    assert mins == sorted(mins)


def test_unknown_dimension_raises() -> None:
    graph, scores = _graph_and_scores()
    with pytest.raises(ValueError):
        group_scores(graph, scores, "bogus")
