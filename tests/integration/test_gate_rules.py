"""What each gate rule counts, and when a rule refuses to count at all.

Two ways the gate failed open are pinned here:

* **A `query_max` filter could match nothing by mistake.** Rows were kept when
  ``str(row.get(key)) == value``, with no check on ``key``. A misspelt column
  (``severty``) or a value in another case (``Critical``) matched no row, the rule counted
  0 and passed. A filter key the query does not declare is now a configuration error
  (``GATE_ERROR``, exit 2), and values compare ignoring case.
* **`min_score` and `policy_coverage_min` passed with nothing to measure.** On a graph that
  held findings but no Application node, both reported "satisfied vacuously" and the gate
  exited 0: a missing `catalog/applications.yaml` turned the gate green. Both rules now
  raise ``GateNotEvaluatedError`` (exit 3) unless the caller opts in with ``allow_empty``
  (``--allow-empty-graph``).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from appsec_kg.application.gate_service import GateService
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.domain.entities import Finding, Provenance
from appsec_kg.domain.enums import FindingStatus, Severity
from appsec_kg.domain.gate_policy import GatePolicy
from appsec_kg.errors import GateError, GateNotEvaluatedError
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph
from appsec_kg.presentation.cli import app

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
DEMO_POLICY = ROOT / "examples" / "gate.demo.yaml"
NOW = datetime(2026, 9, 1, tzinfo=UTC)
PROV = Provenance(source="test", ingested_at=NOW, parser="test")

runner = CliRunner()


def _policy(*rules: dict[str, Any]) -> GatePolicy:
    return GatePolicy.model_validate({"version": "1.0", "rules": list(rules)})


def _finding(
    finding_id: str,
    severity: str,
    *,
    status: FindingStatus = FindingStatus.OPEN,
    vulnerability_id: str | None = None,
) -> Finding:
    return Finding(
        id=finding_id,
        name=finding_id,
        observed_at=NOW,
        provenance=PROV,
        tool="semgrep",
        severity=Severity(severity),
        finding_status=status,
        vulnerability_id=vulnerability_id,
    )


def _graph(*entities: Any) -> SecurityGraph:
    graph = SecurityGraph()
    for entity in entities:
        graph.add_entity(entity)
    return graph


@pytest.fixture(scope="module")
def demo_graph() -> SecurityGraph:
    return GraphService().build(IngestService().ingest(DEMO))


# ------------------------------------------------------------------ query_max filter

# The demo graph has exactly one open critical finding without a control.
_CRITICAL_QUERY = "critical-findings-without-control"


@pytest.mark.parametrize("key", ["severty", "Severity", "sev"])
def test_filter_key_the_query_does_not_declare_is_a_configuration_error(
    demo_graph: SecurityGraph, key: str
) -> None:
    policy = _policy(
        {
            "name": "no-critical",
            "type": "query_max",
            "query": _CRITICAL_QUERY,
            "filter": {key: "critical"},
            "max_rows": 0,
        }
    )

    with pytest.raises(GateError) as excinfo:
        GateService().evaluate(demo_graph, policy)

    assert not isinstance(excinfo.value, GateNotEvaluatedError)
    assert excinfo.value.code == "GATE_ERROR"
    assert repr(key) in str(excinfo.value)
    assert excinfo.value.hint is not None
    assert "severity" in excinfo.value.hint


@pytest.mark.parametrize("value", ["critical", "Critical", "CRITICAL"])
def test_filter_values_compare_ignoring_case(demo_graph: SecurityGraph, value: str) -> None:
    policy = _policy(
        {
            "name": "no-critical",
            "type": "query_max",
            "query": _CRITICAL_QUERY,
            "filter": {"severity": value},
            "max_rows": 0,
        }
    )

    result = GateService().evaluate(demo_graph, policy)

    assert result.passed is False
    assert result.rules[0].evidence["row_count"] == 1


def test_filter_on_a_boolean_column_matches_true_and_false(demo_graph: SecurityGraph) -> None:
    """Row values are compared as text: a boolean column reads `true` / `false`."""
    policy = _policy(
        {
            "name": "with-threat-model",
            "type": "query_max",
            "query": "posture-by-application",
            "filter": {"has_threat_model": "true"},
            "max_rows": 5,
        },
        {
            "name": "without-threat-model",
            "type": "query_max",
            "query": "posture-by-application",
            "filter": {"has_threat_model": "false"},
            "max_rows": 5,
        },
    )

    result = GateService().evaluate(demo_graph, policy)

    assert [r.evidence["row_count"] for r in result.rules] == [1, 2]


def test_filter_value_that_matches_no_row_still_passes(demo_graph: SecurityGraph) -> None:
    """Only the key is checked: a value no row holds is a legitimate zero."""
    policy = _policy(
        {
            "name": "no-info",
            "type": "query_max",
            "query": _CRITICAL_QUERY,
            "filter": {"severity": "info"},
            "max_rows": 0,
        }
    )

    assert GateService().evaluate(demo_graph, policy).passed is True


def test_cli_gate_with_a_misspelt_filter_key_exits_2(tmp_path: Path) -> None:
    graph_path = tmp_path / "graph.json"
    assert runner.invoke(app, ["ingest", str(DEMO), "--out", str(graph_path)]).exit_code == 0
    policy = tmp_path / "typo.yaml"
    policy.write_text(
        'version: "1.0"\n'
        "rules:\n"
        "  - name: no-critical\n"
        "    type: query_max\n"
        f"    query: {_CRITICAL_QUERY}\n"
        "    filter:\n"
        "      severty: critical\n"
        "    max_rows: 0\n",
        encoding="utf-8",
    )

    result = runner.invoke(app, ["gate", str(graph_path), "--policy", str(policy)])

    assert result.exit_code == 2, result.output
    assert "GATE_ERROR" in result.output
    assert "severty" in result.output


# ------------------------------------------------- rules with no application to measure

_APPLICATION_RULES = [
    {"name": "min-score", "type": "min_score", "by": "application", "threshold": 90},
    {
        "name": "sast-coverage",
        "type": "policy_coverage_min",
        "control_family": "SAST",
        "min_coverage_pct": 100,
    },
]


@pytest.mark.parametrize("rule", _APPLICATION_RULES, ids=lambda r: r["type"])
def test_application_rule_on_a_graph_without_applications_is_not_evaluated(
    rule: dict[str, Any],
) -> None:
    graph = _graph(_finding("finding:a", "critical"))

    with pytest.raises(GateNotEvaluatedError) as excinfo:
        GateService().evaluate(graph, _policy(rule))

    assert excinfo.value.code == "GATE_NOT_EVALUATED"
    assert repr(rule["name"]) in str(excinfo.value)
    assert excinfo.value.hint is not None
    assert "--allow-empty-graph" in excinfo.value.hint


@pytest.mark.parametrize("rule", _APPLICATION_RULES, ids=lambda r: r["type"])
def test_application_rule_without_applications_passes_when_opted_in(
    rule: dict[str, Any],
) -> None:
    graph = _graph(_finding("finding:a", "critical"))

    result = GateService().evaluate(graph, _policy(rule), allow_empty=True)

    assert result.passed is True
    assert "vacuously" in result.rules[0].detail


def test_cli_gate_on_a_graph_without_applications_exits_3(tmp_path: Path) -> None:
    """The demo policy's `min_score` rule has nothing to score: exit 3, not a green 0."""
    graph_path = tmp_path / "graph.json"
    graph_path.write_text(
        json.dumps(_graph(_finding("finding:a", "medium")).to_dict()), encoding="utf-8"
    )

    refused = runner.invoke(app, ["gate", str(graph_path), "--policy", str(DEMO_POLICY)])
    opted_in = runner.invoke(
        app, ["gate", str(graph_path), "--policy", str(DEMO_POLICY), "--allow-empty-graph"]
    )

    assert refused.exit_code == 3, refused.output
    assert "GATE_NOT_EVALUATED" in refused.output
    assert "minimum-application-score" in refused.output
    assert opted_in.exit_code == 0, opted_in.output
