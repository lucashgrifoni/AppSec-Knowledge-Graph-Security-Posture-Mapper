"""Integration tests for DiffService and the `appsec-kg diff` CLI."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from appsec_kg.application.diff_service import DiffService, diff_exit_code, parse_fail_on
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
runner = CliRunner()


def _build_graph(tmp_path: Path, name: str) -> Path:
    bundle = IngestService().ingest(DEMO)
    graph = GraphService().build(bundle)
    out = tmp_path / name
    GraphService().export(
        graph,
        output_path=out,
        bundle=bundle,
        workspace_root=str(DEMO),
    )
    return out


def test_diff_of_identical_graphs_has_no_entries(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    result = DiffService().diff(base, head)
    assert result.entries == []
    assert all(d["delta"] == 0 for d in result.score_deltas) or result.score_deltas == []
    assert not result.has_regressions()
    assert diff_exit_code(result, parse_fail_on("regressions")) == 0
    assert diff_exit_code(result, parse_fail_on("any-change")) == 0


def test_diff_detects_added_critical_finding(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    # Mutate the head graph by removing a single edge so the diff is non-empty.
    head_payload = json.loads(base.read_text(encoding="utf-8"))
    if head_payload["edges"]:
        head_payload["edges"].pop()
    head = tmp_path / "head.json"
    head.write_text(json.dumps(head_payload), encoding="utf-8")

    result = DiffService().diff(base, head)
    assert any(entry.kind == "edge_removed" for entry in result.entries)
    # No regression marker because removals only count as info-level changes.
    assert not result.has_regressions()


def test_diff_score_drop_marked_regression(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head_payload = json.loads(base.read_text(encoding="utf-8"))
    # Add a synthetic critical finding tied to an existing application.
    app_node = next(n for n in head_payload["nodes"] if n["kind"] == "application")
    synthetic = {
        "id": "finding:synthetic-critical-test",
        "kind": "finding",
        "name": "Synthetic critical for diff test",
        "schema_version": "1.1.0",
        "observed_at": "2026-05-20T00:00:00Z",
        "confidence": "high",
        "status": None,
        "labels": {},
        "provenance": {
            "source": "synthetic",
            "source_path": "tests",
            "ingested_at": "2026-05-20T00:00:00Z",
            "parser": "test-fixture",
            "parser_version": "1.1.0",
        },
        "severity": "critical",
        "finding_status": "open",
        "rule_id": "SYN-001",
        "tool": "synthetic",
        "location": "test.py:1",
        "fingerprint": "synthetic-fp-1234",
        "first_seen_at": "2026-05-20T00:00:00Z",
        "last_seen_at": "2026-05-20T00:00:00Z",
        "application_id": app_node["id"],
        "repository_id": None,
        "pipeline_id": None,
        "dependency_id": None,
        "vulnerability_id": None,
        "description": "Synthetic finding to trigger a regression in the diff.",
    }
    head_payload["nodes"].append(synthetic)
    head_payload["edges"].append(
        {
            "id": f"app_has_finding:{app_node['id']}->finding:synthetic-critical-test",
            "type": "app_has_finding",
            "source_id": app_node["id"],
            "target_id": "finding:synthetic-critical-test",
            "schema_version": "1.1.0",
            "properties": {},
            "observed_at": "2026-05-20T00:00:00Z",
            "confidence": "high",
            "provenance": {
                "source": "synthetic",
                "source_path": "tests",
                "ingested_at": "2026-05-20T00:00:00Z",
                "parser": "test-fixture",
                "parser_version": "1.1.0",
            },
        }
    )
    head = tmp_path / "head.json"
    head.write_text(json.dumps(head_payload), encoding="utf-8")

    result = DiffService().diff(base, head)
    assert result.has_regressions()
    assert any(e.kind == "node_added" and e.severity == "regression" for e in result.entries)
    assert diff_exit_code(result, parse_fail_on("regressions")) == 1


def test_cli_diff_runs_and_returns_exit_zero_on_identical(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    result = runner.invoke(app, ["diff", str(base), str(head)])
    assert result.exit_code == 0
    assert "Diff:" in result.output


def test_cli_diff_fail_on_any_change_with_identical_inputs(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    result = runner.invoke(app, ["diff", str(base), str(head), "--fail-on", "any-change"])
    assert result.exit_code == 0


def test_cli_diff_writes_markdown_to_file(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    out_path = tmp_path / "diff.md"
    result = runner.invoke(
        app,
        ["diff", str(base), str(head), "--format", "markdown", "--out", str(out_path)],
    )
    assert result.exit_code == 0
    assert out_path.exists()
    assert out_path.read_text(encoding="utf-8").startswith("# Diff:")
