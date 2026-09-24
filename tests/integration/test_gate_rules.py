"""What each gate rule counts, and when a rule refuses to count at all.

Three ways the gate failed open are pinned here:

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
* **`max_severity` passed when no findings file reached the workspace.** The graph held no
  finding, exactly like a clean scan, and the rule passed. `ingest` now records a
  `no-findings-sources` warning in graph.json, and `max_severity` on such a graph raises
  ``GateNotEvaluatedError`` too.

`max_severity` and `policy_coverage_min` had no test at all. They are covered here, and
`max_severity` now applies the score's own waiver: a finding under an active, unexpired
exception is not counted, as the score's `SCR-001` / `SCR-002` skip it. It used to count it,
so the gate could block on a risk that had been formally accepted. A VEX statement waives no
finding, in the gate as in the score: statements are matched by vulnerability id only, so
one about another product would clear the same CVE in every application.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from appsec_kg.application.gate_service import GateService, ingested_without_findings_source
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import (
    Application,
    Control,
    ExceptionRecord,
    Finding,
    Provenance,
    VexStatement,
    Vulnerability,
)
from appsec_kg.domain.enums import (
    ExceptionStatus,
    FindingStatus,
    RelationshipType,
    Severity,
    VexState,
)
from appsec_kg.domain.gate_policy import GatePolicy
from appsec_kg.domain.relationships import Relationship, make_edge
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


def _app(app_id: str) -> Application:
    return Application(id=app_id, name=app_id, observed_at=NOW, provenance=PROV)


def _control(control_id: str, family: str, covers: list[str], *, enforced: bool = True) -> Control:
    return Control(
        id=control_id,
        name=control_id,
        observed_at=NOW,
        provenance=PROV,
        control_family=family,
        enforced=enforced,
        covers_application_ids=covers,
    )


def _edge(rel_type: RelationshipType, source_id: str, target_id: str) -> Relationship:
    return make_edge(rel_type, source_id, target_id, observed_at=NOW, provenance=PROV)


def _graph(*entities: Any, edges: tuple[Relationship, ...] = ()) -> SecurityGraph:
    graph = SecurityGraph()
    for entity in entities:
        graph.add_entity(entity)
    for edge in edges:
        graph.add_relationship(edge)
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


# ------------------------------------------------------------------ max_severity


def _cap(severity: str = "medium", **extra: str) -> GatePolicy:
    return _policy({"name": "cap", "type": "max_severity", "severity": severity, **extra})


def test_max_severity_passes_when_no_finding_is_above_the_cap() -> None:
    graph = _graph(_finding("finding:low", "low"), _finding("finding:medium", "medium"))

    result = GateService().evaluate(graph, _cap("medium"))

    assert result.passed is True
    assert result.rules[0].evidence["breaches"] == 0


def test_max_severity_fails_on_a_finding_above_the_cap() -> None:
    graph = _graph(_finding("finding:medium", "medium"), _finding("finding:high", "high"))

    result = GateService().evaluate(graph, _cap("medium"))

    assert result.passed is False
    assert result.rules[0].evidence["breaches"] == 1
    assert "finding:high" in result.rules[0].detail


@pytest.mark.parametrize(
    ("finding_status", "rule_status", "passed"),
    [
        (FindingStatus.OPEN, None, False),
        (FindingStatus.TRIAGED, None, True),
        (FindingStatus.RESOLVED, None, True),
        (FindingStatus.TRIAGED, "triaged", False),
        (FindingStatus.OPEN, "triaged", True),
        (FindingStatus.IN_PROGRESS, "in_progress", False),
    ],
)
def test_max_severity_counts_only_findings_in_the_configured_status(
    finding_status: FindingStatus, rule_status: str | None, passed: bool
) -> None:
    """`finding_status` defaults to `open`; a finding in any other status is not counted."""
    graph = _graph(_finding("finding:high", "high", status=finding_status))
    extra = {"finding_status": rule_status} if rule_status else {}

    result = GateService().evaluate(graph, _cap("medium", **extra))

    assert result.passed is passed


def _excepted(
    status: ExceptionStatus, expires_at: datetime | None
) -> tuple[ExceptionRecord, Relationship]:
    record = ExceptionRecord(
        id="exception:x",
        name="exception:x",
        observed_at=NOW,
        provenance=PROV,
        exception_status=status,
        expires_at=expires_at,
        finding_ids=["finding:high"],
    )
    return record, _edge(RelationshipType.EXCEPTION_COVERS_FINDING, record.id, "finding:high")


@pytest.mark.parametrize(
    ("status", "expires_at", "passed"),
    [
        (ExceptionStatus.ACTIVE, None, True),
        (ExceptionStatus.ACTIVE, datetime(2999, 1, 1, tzinfo=UTC), True),
        (ExceptionStatus.ACTIVE, datetime(2020, 1, 1, tzinfo=UTC), False),
        (ExceptionStatus.EXPIRED, None, False),
        (ExceptionStatus.REVOKED, None, False),
    ],
    ids=["active", "active-until-2999", "active-but-past-expiry", "expired", "revoked"],
)
def test_max_severity_leaves_out_a_finding_under_an_active_exception(
    status: ExceptionStatus, expires_at: datetime | None, passed: bool
) -> None:
    """Same test as the score's `SCR-001` / `SCR-002`: active status and not yet expired."""
    record, edge = _excepted(status, expires_at)
    graph = _graph(_finding("finding:high", "high"), record, edges=(edge,))

    result = GateService().evaluate(graph, _cap("medium"))

    assert result.passed is passed
    assert result.rules[0].evidence["excepted"] == (1 if passed else 0)


def _vex_on(
    vuln_id: str, cve: str, state: VexState, *, target: str | None = None
) -> tuple[Vulnerability, VexStatement, Relationship]:
    vuln = Vulnerability(
        id=vuln_id,
        name=cve,
        observed_at=NOW,
        provenance=PROV,
        cve_id=cve,
        severity=Severity.HIGH,
    )
    statement = VexStatement(
        id=f"vex:{cve}",
        name=f"vex:{cve}",
        observed_at=NOW,
        provenance=PROV,
        state=state,
        issuer="vendor",
        issued_at=NOW,
        affected_vulnerability_id=cve,
        affected_target_id=target,
        statement_format="openvex",
    )
    return vuln, statement, _edge(RelationshipType.VEX_AFFECTS_VULNERABILITY, statement.id, vuln_id)


@pytest.mark.parametrize(
    "state",
    [VexState.NOT_AFFECTED, VexState.FIXED, VexState.AFFECTED, VexState.UNDER_INVESTIGATION],
)
def test_max_severity_still_counts_a_finding_whose_vulnerability_vex_clears(
    state: VexState,
) -> None:
    """VEX does not waive a finding, in the gate as in the score's `SCR-001` / `SCR-002`."""
    vuln, statement, edge = _vex_on("vuln:CVE-2024-0001", "CVE-2024-0001", state)
    graph = _graph(
        _finding("finding:high", "high", vulnerability_id=vuln.id),
        vuln,
        statement,
        edges=(edge,),
    )

    result = GateService().evaluate(graph, _cap("medium"))

    assert result.passed is False
    assert result.rules[0].evidence["breaches"] == 1


@pytest.mark.parametrize("state", [VexState.NOT_AFFECTED, VexState.FIXED])
def test_a_vex_statement_about_another_product_does_not_clear_the_gate(state: VexState) -> None:
    """A statement scoped to `pkg:app/a` must not clear the same CVE found in app:b.

    VEX statements are matched by vulnerability id only, with no product scope yet, so
    waiving on them let one application's statement clear the CVE for every application.
    """
    vuln, statement, vex_edge = _vex_on(
        "vuln:CVE-2024-9999", "CVE-2024-9999", state, target="pkg:app/a@1.0"
    )
    finding = _finding("finding:b", "critical", vulnerability_id=vuln.id)
    graph = _graph(
        _app("app:b"),
        finding,
        vuln,
        statement,
        edges=(vex_edge, _edge(RelationshipType.APP_HAS_FINDING, "app:b", finding.id)),
    )

    result = GateService().evaluate(graph, _cap("high"))

    assert result.passed is False
    assert result.rules[0].evidence["breaches"] == 1


def test_max_severity_counts_the_findings_the_score_charges() -> None:
    """The gate and the score's `SCR-001` agree on which open findings count."""
    record, exception_edge = _excepted(ExceptionStatus.ACTIVE, None)
    vuln, statement, vex_edge = _vex_on(
        "vuln:CVE-2024-0001", "CVE-2024-0001", VexState.NOT_AFFECTED
    )
    findings = [
        _finding("finding:high", "critical"),  # the one the exception covers
        _finding("finding:vex", "critical", vulnerability_id=vuln.id),
        _finding("finding:plain", "critical"),
    ]
    graph = _graph(
        _app("app:a"),
        *findings,
        record,
        vuln,
        statement,
        edges=(
            exception_edge,
            vex_edge,
            *(_edge(RelationshipType.APP_HAS_FINDING, "app:a", f.id) for f in findings),
        ),
    )

    gate = GateService().evaluate(graph, _cap("high")).rules[0]
    [score] = ScoringService(now=NOW).score_applications(graph)
    charged = {f.related_entity_id for f in score.negative_factors if f.rule_id == "SCR-001"}

    assert charged == {"finding:vex", "finding:plain"}
    assert gate.evidence["breaches"] == len(charged)
    assert gate.evidence["excepted"] == 1
    assert set(gate.evidence) == {"severity_cap", "status_filter", "breaches", "excepted"}


# --------------------------------------------- max_severity with no findings source
#
# Zero findings is a real result when a scanner ran and found nothing, so max_severity
# passes on it. It is not a result when no findings file reached the workspace: ingest then
# records a `no-findings-sources` warning in graph.json, and the gate reads it back.


def test_max_severity_on_a_graph_ingested_without_a_findings_source_is_not_evaluated() -> None:
    with pytest.raises(GateNotEvaluatedError) as excinfo:
        GateService().evaluate(_graph(_app("app:a")), _cap("medium"), no_findings_source=True)

    assert excinfo.value.code == "GATE_NOT_EVALUATED"
    assert "'cap'" in str(excinfo.value)
    assert excinfo.value.hint is not None
    assert "--allow-empty-graph" in excinfo.value.hint


def test_max_severity_without_a_findings_source_passes_when_opted_in() -> None:
    result = GateService().evaluate(
        _graph(_app("app:a")), _cap("medium"), no_findings_source=True, allow_empty=True
    )

    assert result.passed is True
    assert result.rules[0].evidence["breaches"] == 0


def test_a_missing_findings_source_leaves_the_other_rules_evaluated() -> None:
    """Only max_severity refuses: a query_max rule may count anything, not only findings."""
    policy = _policy(
        {"name": "rows", "type": "query_max", "query": "apps-without-threat-model", "max_rows": 5},
        {
            "name": "coverage",
            "type": "policy_coverage_min",
            "control_family": "SAST",
            "min_coverage_pct": 0,
        },
    )

    result = GateService().evaluate(_graph(_app("app:a")), policy, no_findings_source=True)

    assert [r.passed for r in result.rules] == [True, True]


@pytest.mark.parametrize(
    ("metadata", "expected"),
    [
        ({"issues": [{"level": "warning", "code": "no-findings-sources"}]}, True),
        ({"issues": [{"code": "repo-no-owner"}, {"code": "no-findings-sources"}]}, True),
        ({"issues": [{"code": "repo-no-owner"}]}, False),
        ({"issues": []}, False),
        ({}, False),
        # graph.json is an input: a metadata block of another shape reads as "no warning".
        ([], False),
        ("no-findings-sources", False),
        ({"issues": "no-findings-sources"}, False),
        ({"issues": ["no-findings-sources", 3, None, {"code": 3}]}, False),
    ],
)
def test_ingested_without_findings_source_reads_the_ingest_warning(
    metadata: object, expected: bool
) -> None:
    assert ingested_without_findings_source(metadata) is expected


def _ingest(workspace: Path, tmp_path: Path) -> Path:
    graph_path = tmp_path / "graph.json"
    result = runner.invoke(app, ["ingest", str(workspace), "--out", str(graph_path)])
    assert result.exit_code == 0, result.output
    return graph_path


def _cap_policy_file(tmp_path: Path) -> Path:
    policy = tmp_path / "cap.yaml"
    policy.write_text(
        'version: "1.0"\nrules:\n  - name: cap\n    type: max_severity\n    severity: medium\n',
        encoding="utf-8",
    )
    return policy


def _demo_copy(tmp_path: Path) -> Path:
    workspace = tmp_path / "ws"
    shutil.copytree(DEMO, workspace)
    return workspace


def test_cli_gate_max_severity_after_ingesting_no_findings_file_exits_3(tmp_path: Path) -> None:
    """The findings artifact never reached the workspace: exit 3, not a green 0."""
    workspace = _demo_copy(tmp_path)
    (workspace / "findings" / "code-scanning.sarif").unlink()
    graph_path = _ingest(workspace, tmp_path)
    policy = _cap_policy_file(tmp_path)

    refused = runner.invoke(app, ["gate", str(graph_path), "--policy", str(policy)])
    opted_in = runner.invoke(
        app, ["gate", str(graph_path), "--policy", str(policy), "--allow-empty-graph"]
    )

    assert refused.exit_code == 3, refused.output
    assert "GATE_NOT_EVALUATED" in refused.output
    assert opted_in.exit_code == 0, opted_in.output


def test_cli_gate_max_severity_after_a_findings_file_with_no_results_passes(
    tmp_path: Path,
) -> None:
    """A scanner that ran and found nothing is a clean scan, and the gate says so."""
    workspace = _demo_copy(tmp_path)
    (workspace / "findings" / "code-scanning.sarif").write_text(
        '{"version": "2.1.0", "runs": []}', encoding="utf-8"
    )
    graph_path = _ingest(workspace, tmp_path)

    result = runner.invoke(
        app, ["gate", str(graph_path), "--policy", str(_cap_policy_file(tmp_path))]
    )

    assert result.exit_code == 0, result.output


# ------------------------------------------------------------------ policy_coverage_min


def _coverage(family: str, min_pct: int) -> GatePolicy:
    return _policy(
        {
            "name": "coverage",
            "type": "policy_coverage_min",
            "control_family": family,
            "min_coverage_pct": min_pct,
        }
    )


def test_policy_coverage_min_passes_when_every_application_is_covered() -> None:
    graph = _graph(_app("app:a"), _app("app:b"), _control("c:sast", "SAST", ["app:a", "app:b"]))

    result = GateService().evaluate(graph, _coverage("SAST", 100))

    assert result.passed is True
    assert result.rules[0].evidence["coverage_pct"] == 100


@pytest.mark.parametrize(("min_pct", "passed"), [(100, False), (51, False), (50, True)])
def test_policy_coverage_min_compares_the_covered_share_with_the_minimum(
    min_pct: int, passed: bool
) -> None:
    graph = _graph(_app("app:a"), _app("app:b"), _control("c:sast", "SAST", ["app:a"]))

    result = GateService().evaluate(graph, _coverage("SAST", min_pct))

    assert result.passed is passed
    assert result.rules[0].evidence["coverage_pct"] == 50
    assert "1/2" in result.rules[0].detail


@pytest.mark.parametrize(
    ("covered", "total", "min_pct", "passed", "shown"),
    [
        (199, 200, 100, False, 99),
        (179, 200, 90, False, 89),
        (2, 3, 67, False, 66),
        (2, 3, 66, True, 66),
        (180, 200, 90, True, 90),
    ],
    ids=["199of200-min100", "179of200-min90", "2of3-min67", "2of3-min66", "180of200-min90"],
)
def test_policy_coverage_min_compares_the_exact_share_not_a_rounded_one(
    covered: int, total: int, min_pct: int, passed: bool, shown: int
) -> None:
    """199 of 200 is not 100%: the share used to be rounded before it was compared."""
    apps = [_app(f"app:{i:03d}") for i in range(total)]
    graph = _graph(*apps, _control("c:sast", "SAST", [a.id for a in apps[:covered]]))

    result = GateService().evaluate(graph, _coverage("SAST", min_pct))

    assert result.passed is passed
    # Shown rounded down, so the percentage never reads as meeting a minimum it misses.
    assert result.rules[0].evidence["coverage_pct"] == shown
    assert f"{covered}/{total}" in result.rules[0].detail


@pytest.mark.parametrize("family", ["SAST", "sast", "Sast"])
def test_policy_coverage_min_compares_the_family_ignoring_case(family: str) -> None:
    graph = _graph(_app("app:a"), _control("c:sast", "SAST", ["app:a"]))

    assert GateService().evaluate(graph, _coverage(family, 100)).passed is True


def test_policy_coverage_min_ignores_a_control_that_is_not_enforced() -> None:
    graph = _graph(_app("app:a"), _control("c:sast", "SAST", ["app:a"], enforced=False))

    result = GateService().evaluate(graph, _coverage("SAST", 100))

    assert result.passed is False
    assert result.rules[0].evidence["coverage_pct"] == 0


def test_policy_coverage_min_ignores_a_control_of_another_family() -> None:
    graph = _graph(_app("app:a"), _control("c:sca", "SCA", ["app:a"]))

    assert GateService().evaluate(graph, _coverage("SAST", 100)).passed is False
