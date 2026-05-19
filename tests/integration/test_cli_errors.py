"""Integration tests for the unified CLI error handler."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from appsec_kg.presentation.cli import app

runner = CliRunner()


def test_validate_missing_workspace_exits_2_with_code() -> None:
    result = runner.invoke(app, ["validate", "/path/that/does/not/exist"])
    assert result.exit_code == 2
    assert "[WORKSPACE_NOT_FOUND]" in result.output


def test_ingest_missing_workspace_exits_2_with_code() -> None:
    result = runner.invoke(app, ["ingest", "/path/that/does/not/exist"])
    assert result.exit_code == 2
    assert "[WORKSPACE_NOT_FOUND]" in result.output


def test_query_missing_graph_exits_2_with_code(tmp_path: Path) -> None:
    missing = tmp_path / "nope.json"
    result = runner.invoke(app, ["query", str(missing), "repositories-without-owner"])
    assert result.exit_code == 2
    assert "[GRAPH_NOT_FOUND]" in result.output


def test_query_unknown_name_exits_with_unknown_query_code(tmp_path: Path) -> None:
    # Build a real graph first using the demo workspace.
    demo = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
    graph_path = tmp_path / "graph.json"
    ingest = runner.invoke(app, ["ingest", str(demo), "--out", str(graph_path)])
    assert ingest.exit_code == 0, ingest.output

    result = runner.invoke(app, ["query", str(graph_path), "no-such-query"])
    assert result.exit_code == 2
    assert "[UNKNOWN_QUERY]" in result.output
