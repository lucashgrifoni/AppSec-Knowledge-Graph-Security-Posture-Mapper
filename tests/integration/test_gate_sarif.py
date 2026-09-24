"""The SARIF file `gate --sarif-out` writes.

GitHub code scanning rejects a SARIF result without a location ("expected at least one
location"), and the gate emitted none, so the file the docs pointed at
`github/codeql-action/upload-sarif` could not be uploaded. The driver also claimed version
"1.0" whatever appsec-kg release produced it. Each result now points at the policy file, at
the line of the rule that failed, and the driver carries the package version.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from appsec_kg import __version__
from appsec_kg.application.gate_service import GateService, load_policy, policy_rule_lines
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph
from appsec_kg.presentation.cli import app

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"

runner = CliRunner()

# Rules 1 and 3 fail on the demo workspace, rule 2 passes. The comment and blank lines keep
# each rule off the line its index would suggest.
POLICY = """\
version: "1.0"

# Blocking rules
rules:
  - name: impossibly-high-score
    type: min_score
    by: application
    threshold: 99

  - name: any-score
    type: min_score
    by: application
    threshold: 0

  - name: nothing-above-low
    type: max_severity
    severity: low
"""


def _line_of(rule_name: str) -> int:
    lines = POLICY.splitlines()
    return lines.index(f"  - name: {rule_name}") + 1


@pytest.fixture(scope="module")
def demo_graph() -> SecurityGraph:
    return GraphService().build(IngestService().ingest(DEMO))


@pytest.fixture
def policy_path(tmp_path: Path) -> Path:
    path = tmp_path / "gate.yaml"
    path.write_text(POLICY, encoding="utf-8")
    return path


def _sarif(graph: SecurityGraph, policy_path: Path, **kwargs: Any) -> dict[str, Any]:
    result = GateService().evaluate(graph, load_policy(policy_path))
    return result.to_sarif(policy_path, **kwargs)


def test_every_result_points_at_the_line_of_its_rule(
    demo_graph: SecurityGraph, policy_path: Path
) -> None:
    sarif = _sarif(demo_graph, policy_path, rule_lines=policy_rule_lines(policy_path))

    results = sarif["runs"][0]["results"]
    assert [r["ruleId"] for r in results] == ["impossibly-high-score", "nothing-above-low"]
    for result in results:
        (location,) = result["locations"]
        physical = location["physicalLocation"]
        assert physical["artifactLocation"]["uri"] == policy_path.as_uri()
        assert physical["region"]["startLine"] == _line_of(result["ruleId"])


def test_policy_rule_lines_follow_the_policy_order(policy_path: Path) -> None:
    assert policy_rule_lines(policy_path) == [
        _line_of("impossibly-high-score"),
        _line_of("any-score"),
        _line_of("nothing-above-low"),
    ]


def test_a_result_falls_back_to_line_1_without_rule_lines(
    demo_graph: SecurityGraph, policy_path: Path
) -> None:
    sarif = _sarif(demo_graph, policy_path)

    regions = [r["locations"][0]["physicalLocation"]["region"] for r in sarif["runs"][0]["results"]]
    assert regions == [{"startLine": 1}, {"startLine": 1}]


def test_driver_carries_the_package_version_and_homepage(
    demo_graph: SecurityGraph, policy_path: Path
) -> None:
    driver = _sarif(demo_graph, policy_path)["runs"][0]["tool"]["driver"]
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]

    assert driver["version"] == __version__
    assert driver["informationUri"] == project["urls"]["Homepage"]


def test_output_has_the_properties_sarif_2_1_0_and_github_require(
    demo_graph: SecurityGraph, policy_path: Path
) -> None:
    """The `required` members of the SARIF 2.1.0 schema, plus GitHub's one location."""
    sarif = _sarif(demo_graph, policy_path, rule_lines=policy_rule_lines(policy_path))

    assert sarif["version"] == "2.1.0"
    (run,) = sarif["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"]
    rule_ids = [rule["id"] for rule in driver["rules"]]
    assert run["results"]
    for result in run["results"]:
        assert result["message"]["text"]
        assert result["level"] in {"none", "note", "warning", "error"}
        assert result["ruleId"] in rule_ids
        assert len(result["locations"]) >= 1
        region = result["locations"][0]["physicalLocation"]["region"]
        assert isinstance(region["startLine"], int)
        assert region["startLine"] >= 1


@pytest.mark.parametrize(
    ("relative", "uri"),
    [
        ("gate.yaml", "gate.yaml"),
        ("policies/gate.yaml", "policies/gate.yaml"),
        ("my policies/gate.yaml", "my%20policies/gate.yaml"),
    ],
)
def test_cli_writes_a_relative_policy_path_as_a_relative_uri(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str, uri: str
) -> None:
    """GitHub resolves a relative URI against the repository root the gate ran from."""
    graph_path = tmp_path / "graph.json"
    assert runner.invoke(app, ["ingest", str(DEMO), "--out", str(graph_path)]).exit_code == 0
    policy = tmp_path / relative
    policy.parent.mkdir(parents=True, exist_ok=True)
    policy.write_text(POLICY, encoding="utf-8")
    sarif_path = tmp_path / "gate.sarif"
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(
        app, ["gate", "graph.json", "--policy", relative, "--sarif-out", "gate.sarif"]
    )

    assert result.exit_code == 1, result.output
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    locations = [r["locations"][0]["physicalLocation"] for r in sarif["runs"][0]["results"]]
    assert [loc["artifactLocation"]["uri"] for loc in locations] == [uri, uri]
    assert [loc["region"]["startLine"] for loc in locations] == [
        _line_of("impossibly-high-score"),
        _line_of("nothing-above-low"),
    ]


@pytest.mark.parametrize(
    "text",
    ["", "- a list at the root\n", 'version: "1.0"\n', "rules: not-a-list\n"],
    ids=["empty", "list-root", "no-rules-key", "rules-not-a-sequence"],
)
def test_policy_rule_lines_is_empty_without_a_rules_sequence(tmp_path: Path, text: str) -> None:
    """No line to point at: the SARIF result then falls back to line 1."""
    path = tmp_path / "gate.yaml"
    path.write_text(text, encoding="utf-8")

    assert policy_rule_lines(path) == []


def test_policy_rule_lines_is_empty_for_a_file_that_is_gone(tmp_path: Path) -> None:
    assert policy_rule_lines(tmp_path / "absent.yaml") == []
