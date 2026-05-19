"""Guards that `graph.json` keeps the stable fields a future UI will rely on."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _dump(tmp_path: Path) -> dict:
    pinned = datetime(2026, 4, 24, tzinfo=UTC)
    bundle = IngestService(now=pinned).ingest(DEMO_WORKSPACE)
    graph = GraphService().build(bundle)
    out = tmp_path / "graph.json"
    GraphService().export(graph, output_path=out, bundle=bundle, workspace_root=str(DEMO_WORKSPACE))
    return json.loads(out.read_text(encoding="utf-8"))


def test_top_level_keys_are_stable(tmp_path: Path) -> None:
    payload = _dump(tmp_path)
    for key in [
        "schema_version",
        "domain_schema_version",
        "generator",
        "generated_at",
        "metadata",
        "nodes",
        "edges",
    ]:
        assert key in payload, f"graph.json missing top-level key {key!r}"


def test_every_node_has_required_fields(tmp_path: Path) -> None:
    payload = _dump(tmp_path)
    assert payload["nodes"], "expected at least one node"
    for node in payload["nodes"]:
        for key in ("id", "kind", "name", "schema_version", "provenance"):
            assert key in node, f"node missing {key!r}: {node}"


def test_every_edge_has_required_fields(tmp_path: Path) -> None:
    payload = _dump(tmp_path)
    assert payload["edges"], "expected at least one edge"
    for edge in payload["edges"]:
        for key in ("id", "type", "source_id", "target_id", "provenance"):
            assert key in edge, f"edge missing {key!r}: {edge}"


def test_metadata_contains_counts_and_issues(tmp_path: Path) -> None:
    payload = _dump(tmp_path)
    metadata = payload["metadata"]
    assert "counts" in metadata
    assert "issues" in metadata
    assert metadata["counts"]["applications"] == 3
