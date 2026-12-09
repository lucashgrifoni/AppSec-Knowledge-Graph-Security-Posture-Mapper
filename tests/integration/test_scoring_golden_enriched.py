"""Golden snapshot for the EPSS/KEV-enriched score breakdown.

`test_scoring_golden.py` pins the plain ingest. The enrichment path — the one the README
Quickstart tells every user to run, and the one that decides whether `SCR-EPSS`,
`SCR-KEV` and `SCR-BONUS-NO-KEV` fire — had no value-level regression net at all, so a
change to a KEV/EPSS weight, threshold or gating condition could move every published
score without failing a single test.

Regenerate deliberately, never to make a red test green — the point of the snapshot is
that a score change has to be looked at:

    python -c "from tests.integration.test_scoring_golden_enriched import _render, GOLDEN; \
GOLDEN.write_text(_render(), encoding='utf-8')"
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService

ROOT = Path(__file__).resolve().parents[2]
DEMO_WORKSPACE = ROOT / "examples" / "demo-workspace"
FIXTURES = ROOT / "tests" / "fixtures"
GOLDEN = FIXTURES / "golden" / "posture-scores-enriched.json"

# Pinned so `first_seen_at`/`last_seen_at` cannot drift the snapshot.
NOW = datetime(2026, 4, 24, tzinfo=UTC)


def _render() -> str:
    bundle = IngestService(now=NOW).ingest(
        DEMO_WORKSPACE,
        epss_feed_path=FIXTURES / "epss_demo.csv",
        kev_feed_path=FIXTURES / "kev_demo.json",
        opencre_cache_path=FIXTURES / "opencre_demo.json",
    )
    graph = GraphService().build(bundle)
    scores = ScoringService(now=NOW).score_applications(graph)
    return json.dumps([s.to_dict() for s in scores], indent=2, ensure_ascii=False, sort_keys=True)


def test_enriched_score_breakdown_matches_golden() -> None:
    assert GOLDEN.is_file(), f"missing golden snapshot: {GOLDEN}"
    assert _render() == GOLDEN.read_text(encoding="utf-8"), (
        "Enriched score breakdown drifted from the golden snapshot"
    )


def test_enrichment_actually_changes_the_outcome() -> None:
    """Guard the guard: if enrichment stopped applying, the golden above would still pass."""
    plain_bundle = IngestService(now=NOW).ingest(DEMO_WORKSPACE)
    plain = ScoringService(now=NOW).score_applications(GraphService().build(plain_bundle))
    enriched = json.loads(_render())

    plain_by_id = {s.application_id: s.score() for s in plain}
    enriched_by_id = {s["application_id"]: s["score"] for s in enriched}

    assert plain_by_id.keys() == enriched_by_id.keys()
    assert plain_by_id != enriched_by_id, "EPSS/KEV enrichment had no effect on any score"

    rule_ids = {
        factor["rule_id"]
        for app in enriched
        for key in ("negative_factors", "positive_factors")
        for factor in app[key]
    }
    assert "SCR-EPSS" in rule_ids
    assert "SCR-KEV" in rule_ids
