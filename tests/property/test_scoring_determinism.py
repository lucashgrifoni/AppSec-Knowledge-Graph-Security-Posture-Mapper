"""Property: with ``now`` pinned, scoring is byte-identical from one run to the next.

The golden snapshots pin one ``now``. These properties hold for any ``now``: two
independent ``ScoringService`` runs over the same graph, and runs over two copies of the
graph loaded separately from the same ``graph.json``, serialize to the same bytes. The
graph is the EPSS/KEV/OpenCRE-enriched demo workspace plus the scanner fixtures, so the
EPSS, KEV, exception-expiry and scanner-finding rules all take part.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
FIXTURES = ROOT / "tests" / "fixtures"
INGESTED_AT = datetime(2026, 4, 24, tzinfo=UTC)

# Each example scores the whole enriched demo at least twice, and only `now` varies, so a
# few dozen draws cover it; the profile's seed and deadline still apply.
FEW = settings(max_examples=20)

# Falls on both sides of the demo's exception expiries (2026-03-31, 2026-12-31), so the
# active and the expired branch of the exception rules both take part.
NOWS = st.datetimes(
    min_value=datetime(2020, 1, 1),
    max_value=datetime(2035, 12, 31),
    timezones=st.just(UTC),
)


def _render(graph: SecurityGraph, now: datetime) -> bytes:
    scores = ScoringService(now=now).score_applications(graph)
    return json.dumps([score.to_dict() for score in scores], ensure_ascii=False).encode("utf-8")


@pytest.fixture(scope="module")
def graph_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    workspace = tmp_path_factory.mktemp("determinism") / "workspace"
    shutil.copytree(DEMO, workspace)
    shutil.copytree(FIXTURES / "scanners", workspace / "findings", dirs_exist_ok=True)
    bundle = IngestService(now=INGESTED_AT).ingest(
        workspace,
        epss_feed_path=FIXTURES / "epss_demo.csv",
        kev_feed_path=FIXTURES / "kev_demo.json",
        opencre_cache_path=FIXTURES / "opencre_demo.json",
    )
    service = GraphService()
    graph = service.build(bundle)
    return service.export(graph, output_path=workspace.parent / "graph.json")


@pytest.fixture(scope="module")
def graph(graph_file: Path) -> SecurityGraph:
    return GraphService().load(graph_file)


@FEW
@given(now=NOWS)
def test_two_runs_on_one_graph_are_byte_identical(graph: SecurityGraph, now: datetime) -> None:
    assert _render(graph, now) == _render(graph, now)


@FEW
@given(now=NOWS)
def test_runs_on_separately_loaded_graphs_are_byte_identical(
    graph_file: Path, now: datetime
) -> None:
    first = GraphService().load(graph_file)
    second = GraphService().load(graph_file)

    assert _render(first, now) == _render(second, now)


def test_scored_graph_is_not_trivial(graph: SecurityGraph) -> None:
    """Identical output over an empty scoring would prove nothing."""
    scores = ScoringService(now=INGESTED_AT).score_applications(graph)
    rules = {factor.rule_id for score in scores for factor in score.negative_factors}

    assert len(scores) >= 3
    assert {"SCR-EPSS", "SCR-KEV"} <= rules
