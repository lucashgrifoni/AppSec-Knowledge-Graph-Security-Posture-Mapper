"""Integration tests: ingesting CycloneDX/SPDX SBOMs emits `Sbom` entities + edges."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.domain.enums import EntityKind, RelationshipType

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _graph():
    bundle = IngestService(now=datetime(2026, 4, 24, tzinfo=UTC)).ingest(DEMO_WORKSPACE)
    return GraphService().build(bundle)


def test_sbom_entities_are_emitted() -> None:
    graph = _graph()
    sboms = graph.nodes_by_kind(EntityKind.SBOM)
    assert sboms, "no Sbom entities were emitted from the demo SBOM files"
    for sbom in sboms:
        assert sbom.sbom_format in {"cyclonedx", "spdx"}
        assert sbom.document_digest is not None and sbom.document_digest.startswith("sha256:")
        assert sbom.spec_version is not None
        assert sbom.component_count is not None and sbom.component_count >= 0


def test_sbom_describes_artifact_edges_exist() -> None:
    graph = _graph()
    edges = graph.edges_by_type(RelationshipType.SBOM_DESCRIBES_ARTIFACT)
    assert edges, "no SBOM_DESCRIBES_ARTIFACT edges were derived"
    sbom_ids = {s.id for s in graph.nodes_by_kind(EntityKind.SBOM)}
    artifact_ids = {a.id for a in graph.nodes_by_kind(EntityKind.ARTIFACT)}
    for edge in edges:
        assert edge.source_id in sbom_ids
        assert edge.target_id in artifact_ids


def test_sbom_ids_are_stable_across_runs() -> None:
    first = {s.id for s in _graph().nodes_by_kind(EntityKind.SBOM)}
    second = {s.id for s in _graph().nodes_by_kind(EntityKind.SBOM)}
    assert first == second
