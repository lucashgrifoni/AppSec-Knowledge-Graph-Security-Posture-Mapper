"""Integration tests for the graph build + persistence cycle."""

from __future__ import annotations

import json
from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.domain.enums import EntityKind, RelationshipType
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _build_graph() -> SecurityGraph:
    bundle = IngestService().ingest(DEMO_WORKSPACE)
    return GraphService().build(bundle)


def test_graph_has_expected_kinds() -> None:
    graph = _build_graph()
    kinds = {e.kind for e in graph.entities.values()}
    assert EntityKind.APPLICATION in kinds
    assert EntityKind.REPOSITORY in kinds
    assert EntityKind.VULNERABILITY in kinds
    assert EntityKind.CONTROL in kinds
    assert EntityKind.THREAT_MODEL in kinds


def test_shared_dependency_has_edges_from_multiple_repos() -> None:
    graph = _build_graph()
    lodash_id = "dep:pkg:pypi/lodash-compat@4.17.15"
    assert graph.entity(lodash_id) is not None
    incoming_repo_edges = list(graph.incoming(lodash_id, RelationshipType.REPO_HAS_DEPENDENCY))
    repo_sources = {edge.source_id for edge in incoming_repo_edges}
    assert {"repo:payments-api", "repo:marketing-site"}.issubset(repo_sources)


def test_graph_export_and_reload_roundtrip(tmp_path: Path) -> None:
    bundle = IngestService().ingest(DEMO_WORKSPACE)
    service = GraphService()
    graph = service.build(bundle)
    out = tmp_path / "graph.json"
    service.export(graph, output_path=out, bundle=bundle, workspace_root=str(DEMO_WORKSPACE))
    assert out.is_file()

    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.0.0"
    assert "generated_at" in payload
    assert "metadata" in payload and "counts" in payload["metadata"]
    assert payload["nodes"]
    assert payload["edges"]

    reloaded = service.load(out)
    assert len(reloaded.entities) == len(graph.entities)
    assert len(reloaded.relationships) == len(graph.relationships)


def test_graph_export_is_deterministic(tmp_path: Path) -> None:
    # Pinning the ingest timestamp makes provenance reproducible, which is
    # what the plan requires: the *structure* must be deterministic. Wall-
    # clock `generated_at` is naturally allowed to differ between exports.
    from datetime import UTC, datetime

    pinned = datetime(2026, 4, 24, tzinfo=UTC)
    service = GraphService()
    bundle1 = IngestService(now=pinned).ingest(DEMO_WORKSPACE)
    bundle2 = IngestService(now=pinned).ingest(DEMO_WORKSPACE)
    graph1 = service.build(bundle1)
    graph2 = service.build(bundle2)
    out1 = tmp_path / "g1.json"
    out2 = tmp_path / "g2.json"
    service.export(graph1, output_path=out1)
    service.export(graph2, output_path=out2)

    p1 = json.loads(out1.read_text(encoding="utf-8"))
    p2 = json.loads(out2.read_text(encoding="utf-8"))
    for key in ("nodes", "edges", "schema_version"):
        assert p1[key] == p2[key], f"differs at {key}"
