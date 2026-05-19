"""Integration tests for ExplainService and `appsec-kg explain`."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.application.explain_service import ExplainService
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.errors import AppSecKgError
from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
runner = CliRunner()


def _graph():
    bundle = IngestService().ingest(DEMO)
    return GraphService().build(bundle)


def test_explain_application_returns_score() -> None:
    graph = _graph()
    result = ExplainService().explain(graph, "app:payments-api")
    assert result.entity_kind == "application"
    assert result.score is not None
    assert result.score.application_id == "app:payments-api"
    # Should have at least one outgoing edge (repositories, threat model, ...).
    assert result.outgoing


def test_explain_repository_no_score() -> None:
    graph = _graph()
    result = ExplainService().explain(graph, "repo:payments-api")
    assert result.entity_kind == "repository"
    assert result.score is None


def test_explain_unknown_entity_raises() -> None:
    graph = _graph()
    with pytest.raises(AppSecKgError):
        ExplainService().explain(graph, "does-not-exist")


def test_cli_explain_markdown(tmp_path: Path) -> None:
    out = tmp_path / "graph.json"
    ingest = runner.invoke(app, ["ingest", str(DEMO), "--out", str(out)])
    assert ingest.exit_code == 0, ingest.output
    result = runner.invoke(app, ["explain", str(out), "app:payments-api"])
    assert result.exit_code == 0
    assert "Posture score" in result.output


def test_cli_explain_json_to_file(tmp_path: Path) -> None:
    out = tmp_path / "graph.json"
    runner.invoke(app, ["ingest", str(DEMO), "--out", str(out)])
    target = tmp_path / "explain.json"
    result = runner.invoke(
        app, ["explain", str(out), "app:payments-api", "--format", "json", "--out", str(target)]
    )
    assert result.exit_code == 0
    assert target.exists()
    assert '"score"' in target.read_text(encoding="utf-8")
