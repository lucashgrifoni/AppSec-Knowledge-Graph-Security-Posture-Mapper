"""Golden snapshot test: score breakdown of the demo workspace is byte-identical."""

from __future__ import annotations

import json
from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "golden" / "posture-scores.json"


def test_demo_workspace_score_breakdown_matches_golden() -> None:
    bundle = IngestService().ingest(DEMO_WORKSPACE)
    graph = GraphService().build(bundle)
    scores = ScoringService().score_applications(graph)
    actual = json.dumps([s.to_dict() for s in scores], indent=2, ensure_ascii=False, sort_keys=True)
    expected = GOLDEN.read_text(encoding="utf-8")
    assert actual == expected, "Score breakdown drifted from golden snapshot"
