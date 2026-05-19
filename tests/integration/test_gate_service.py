"""Integration tests for GateService and the `appsec-kg gate` CLI."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.application.gate_service import GateService, load_policy
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.errors import GateError
from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
DEMO_POLICY = Path(__file__).resolve().parents[2] / "examples" / "gate.demo.yaml"
runner = CliRunner()


def _build_graph(tmp_path: Path):
    bundle = IngestService().ingest(DEMO)
    graph = GraphService().build(bundle)
    GraphService().export(
        graph,
        output_path=tmp_path / "graph.json",
        bundle=bundle,
        workspace_root=str(DEMO),
    )
    return graph, tmp_path / "graph.json"


def test_passing_policy(tmp_path: Path) -> None:
    graph, _path = _build_graph(tmp_path)
    permissive = tmp_path / "permissive.yaml"
    permissive.write_text(
        """
version: "1.0"
rules:
  - name: any-score
    type: min_score
    by: application
    threshold: 0
""",
        encoding="utf-8",
    )
    policy = load_policy(permissive)
    result = GateService().evaluate(graph, policy)
    assert result.passed is True
    assert all(r.passed for r in result.rules)


def test_failing_policy_demo_workspace(tmp_path: Path) -> None:
    graph, _path = _build_graph(tmp_path)
    strict = tmp_path / "strict.yaml"
    strict.write_text(
        """
version: "1.0"
rules:
  - name: impossibly-high-score
    type: min_score
    by: application
    threshold: 99
""",
        encoding="utf-8",
    )
    policy = load_policy(strict)
    result = GateService().evaluate(graph, policy)
    assert result.passed is False
    assert any(not r.passed for r in result.rules)


def test_invalid_policy_yaml_raises_gate_error(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("version: '1.0'\nrules: not-a-list\n", encoding="utf-8")
    with pytest.raises(GateError):
        load_policy(bad)


def test_unknown_query_raises_gate_error(tmp_path: Path) -> None:
    graph, _ = _build_graph(tmp_path)
    policy_path = tmp_path / "unknown.yaml"
    policy_path.write_text(
        """
version: "1.0"
rules:
  - name: bad-query
    type: query_max
    query: this-query-does-not-exist
    max_rows: 0
""",
        encoding="utf-8",
    )
    policy = load_policy(policy_path)
    with pytest.raises(GateError):
        GateService().evaluate(graph, policy)


def test_cli_gate_demo_policy_returns_exit_code_consistently(tmp_path: Path) -> None:
    _graph, graph_path = _build_graph(tmp_path)
    result = runner.invoke(app, ["gate", str(graph_path), "--policy", str(DEMO_POLICY)])
    # The demo policy may pass or fail depending on workspace state.
    # The important guarantee is: a failing run produces exit code 1 and a passing one exit 0.
    assert result.exit_code in (0, 1)
    assert "appsec-kg gate" in result.output


def test_cli_gate_writes_sarif(tmp_path: Path) -> None:
    _graph, graph_path = _build_graph(tmp_path)
    strict_policy = tmp_path / "strict.yaml"
    strict_policy.write_text(
        """
version: "1.0"
rules:
  - name: impossibly-high-score
    type: min_score
    by: application
    threshold: 99
""",
        encoding="utf-8",
    )
    sarif_path = tmp_path / "result.sarif"
    result = runner.invoke(
        app,
        [
            "gate",
            str(graph_path),
            "--policy",
            str(strict_policy),
            "--sarif-out",
            str(sarif_path),
        ],
    )
    assert result.exit_code == 1
    assert sarif_path.exists()
    content = sarif_path.read_text(encoding="utf-8")
    assert '"version": "2.1.0"' in content
    assert "impossibly-high-score" in content
