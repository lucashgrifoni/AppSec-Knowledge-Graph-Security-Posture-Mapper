"""Which finding statuses count as risk: the score, the risk queries, the gate and the report.

`false_positive` is not a risk. `SCR-001` and `SCR-002` charged it like an open finding,
the risk queries listed it and the report counted it as an open critical. It now drops out
of all of them, as `resolved` already did.

`accepted_risk` is a claim until an active, unexpired exception records the decision.
With one, the finding drops out of the score (as any excepted finding already did), the
risk queries and the report, and a `max_severity` gate reports it as `excepted`. Without
one it keeps its penalty and stays in those views, a `max_severity` gate counts it as
`open` (the rule used to skip it, since it matched the `open` status only), and ingest
raises an `accepted-risk-without-exception` warning.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.application.gate_service import GateService
from appsec_kg.application.integrity_validator import IntegrityValidator
from appsec_kg.application.parse_result import ParsedBundle
from appsec_kg.application.query_service import QueryService
from appsec_kg.application.report_service import ReportService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import (
    Application,
    ExceptionRecord,
    Finding,
    Provenance,
    Repository,
)
from appsec_kg.domain.enums import (
    ExceptionStatus,
    ExposureType,
    FindingStatus,
    RelationshipType,
    Severity,
)
from appsec_kg.domain.gate_policy import GatePolicy
from appsec_kg.domain.relationships import make_edge
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph
from appsec_kg.presentation.cli import app as cli_app

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
NOW = datetime(2026, 9, 1, tzinfo=UTC)
PAST = datetime(2020, 1, 1, tzinfo=UTC)
PROV = Provenance(source="test", ingested_at=NOW, parser="test")
FINDING_ID = "finding:x"

runner = CliRunner()

# (finding status, exception on the finding, whether it is still open risk). "expired"
# is an exception still marked active whose `expires_at` has passed.
CASES = [
    pytest.param("open", None, True, id="open"),
    pytest.param("triaged", None, True, id="triaged"),
    pytest.param("false_positive", None, False, id="false-positive"),
    pytest.param("accepted_risk", None, True, id="accepted-risk-no-exception"),
    pytest.param("accepted_risk", "active", False, id="accepted-risk-active-exception"),
    pytest.param("accepted_risk", "expired", True, id="accepted-risk-expired-exception"),
    pytest.param("resolved", None, False, id="resolved"),
]


def _exception(kind: str | None) -> ExceptionRecord | None:
    if kind is None:
        return None
    return ExceptionRecord(
        id="exception:x",
        name="exception:x",
        observed_at=NOW,
        provenance=PROV,
        exception_status=(ExceptionStatus.REVOKED if kind == "revoked" else ExceptionStatus.ACTIVE),
        expires_at=PAST if kind == "expired" else None,
        finding_ids=[FINDING_ID],
    )


def _finding(status: str, *, tool: str = "semgrep", severity: str = "critical") -> Finding:
    return Finding(
        id=FINDING_ID,
        name="Finding X",
        observed_at=NOW,
        provenance=PROV,
        tool=tool,
        severity=Severity(severity),
        finding_status=FindingStatus(status),
        application_id="app:a",
        repository_id="repo:a",
        location="src/x.py",
    )


def _graph(
    status: str, exception: str | None, *, tool: str = "semgrep", severity: str = "critical"
) -> SecurityGraph:
    graph = SecurityGraph()
    graph.add_entity(
        Application(
            id="app:a",
            name="App A",
            observed_at=NOW,
            provenance=PROV,
            exposure=ExposureType.INTERNET_FACING,
        )
    )
    graph.add_entity(
        Repository(
            id="repo:a", name="repo-a", observed_at=NOW, provenance=PROV, application_id="app:a"
        )
    )
    graph.add_entity(_finding(status, tool=tool, severity=severity))
    edges = [
        (RelationshipType.APP_HAS_REPOSITORY, "app:a", "repo:a"),
        (RelationshipType.APP_HAS_FINDING, "app:a", FINDING_ID),
    ]
    record = _exception(exception)
    if record is not None:
        graph.add_entity(record)
        edges.append((RelationshipType.EXCEPTION_COVERS_FINDING, record.id, FINDING_ID))
    for rel_type, source, target in edges:
        graph.add_relationship(
            make_edge(rel_type, source, target, observed_at=NOW, provenance=PROV)
        )
    return graph


# ------------------------------------------------------------------------------ score


@pytest.mark.parametrize(("status", "exception", "is_risk"), CASES)
def test_score_charges_only_findings_that_are_still_open_risk(
    status: str, exception: str | None, is_risk: bool
) -> None:
    [score] = ScoringService(now=NOW).score_applications(_graph(status, exception))

    charged = [f for f in score.negative_factors if f.rule_id == "SCR-001"]
    assert [f.related_entity_id for f in charged] == ([FINDING_ID] if is_risk else [])
    no_crit_bonus = any(f.rule_id == "SCR-BONUS-NO-CRIT" for f in score.positive_factors)
    assert no_crit_bonus is not is_risk


def test_score_skips_a_false_positive_high_finding() -> None:
    graph = _graph("false_positive", None, severity="high")

    [score] = ScoringService(now=NOW).score_applications(graph)

    assert not [f for f in score.negative_factors if f.rule_id == "SCR-002"]


# ---------------------------------------------------------------------------- queries


@pytest.mark.parametrize(
    ("query", "tool"),
    [
        ("critical-findings-without-control", "semgrep"),
        ("secrets-active-in-default-branch", "gitleaks"),
        ("iac-misconfig-in-internet-facing", "checkov"),
    ],
)
@pytest.mark.parametrize(("status", "exception", "is_risk"), CASES)
def test_risk_queries_list_only_findings_that_are_still_open_risk(
    query: str, tool: str, status: str, exception: str | None, is_risk: bool
) -> None:
    rows = QueryService().run(_graph(status, exception, tool=tool), query).rows

    assert [row["finding_id"] for row in rows] == ([FINDING_ID] if is_risk else [])


@pytest.mark.parametrize(("status", "exception", "is_risk"), CASES)
def test_posture_by_application_counts_only_findings_that_are_still_open_risk(
    status: str, exception: str | None, is_risk: bool
) -> None:
    [row] = QueryService().run(_graph(status, exception), "posture-by-application").rows

    assert row["open_findings"] == int(is_risk)
    assert row["critical_findings"] == int(is_risk)


# ------------------------------------------------------------------------------- gate


def _cap(**extra: str) -> GatePolicy:
    rule = {"name": "cap", "type": "max_severity", "severity": "high", **extra}
    return GatePolicy.model_validate({"version": "1.0", "rules": [rule]})


@pytest.mark.parametrize(
    ("status", "exception", "breaches", "excepted"),
    [
        pytest.param("open", None, 1, 0, id="open"),
        pytest.param("false_positive", None, 0, 0, id="false-positive"),
        pytest.param("accepted_risk", None, 1, 0, id="accepted-risk-no-exception"),
        pytest.param("accepted_risk", "active", 0, 1, id="accepted-risk-active-exception"),
        pytest.param("accepted_risk", "expired", 1, 0, id="accepted-risk-expired-exception"),
        pytest.param("accepted_risk", "revoked", 1, 0, id="accepted-risk-revoked-exception"),
        pytest.param("resolved", None, 0, 0, id="resolved"),
        pytest.param("triaged", None, 0, 0, id="triaged-not-open"),
    ],
)
def test_max_severity_counts_accepted_risk_without_an_exception_as_open(
    status: str, exception: str | None, breaches: int, excepted: int
) -> None:
    """The default `open` filter also takes an `accepted_risk` finding nobody excepted."""
    rule = (
        GateService(scoring_service=ScoringService(now=NOW))
        .evaluate(_graph(status, exception), _cap())
        .rules[0]
    )

    assert rule.passed is (breaches == 0)
    assert rule.evidence["breaches"] == breaches
    assert rule.evidence["excepted"] == excepted


def test_max_severity_names_the_accepted_risk_findings_it_counts() -> None:
    rule = GateService().evaluate(_graph("accepted_risk", None), _cap()).rules[0]

    assert "1 of them accepted_risk with no active exception" in rule.detail


def test_max_severity_with_another_status_filter_still_skips_accepted_risk() -> None:
    rule = GateService().evaluate(_graph("accepted_risk", None), _cap(finding_status="triaged"))

    assert rule.passed is True


# ----------------------------------------------------------------------------- report


@pytest.mark.parametrize(("status", "exception", "is_risk"), CASES)
def test_report_counts_only_critical_findings_that_are_still_open_risk(
    status: str, exception: str | None, is_risk: bool
) -> None:
    report = ReportService(now=NOW).render_markdown(_graph(status, exception))

    assert f"- **Open critical findings**: {int(is_risk)}" in report
    assert ("### Critical findings (unresolved)" in report) is is_risk


# ------------------------------------------------------------------ ingest warning


@pytest.mark.parametrize(
    ("status", "exception", "warned"),
    [
        pytest.param("accepted_risk", None, True, id="accepted-risk-no-exception"),
        pytest.param("accepted_risk", "active", False, id="accepted-risk-active-exception"),
        pytest.param("accepted_risk", "expired", True, id="accepted-risk-expired-exception"),
        pytest.param("accepted_risk", "revoked", True, id="accepted-risk-revoked-exception"),
        pytest.param("open", None, False, id="open"),
        pytest.param("false_positive", None, False, id="false-positive"),
    ],
)
def test_validator_warns_on_accepted_risk_without_an_active_exception(
    status: str, exception: str | None, warned: bool
) -> None:
    bundle = ParsedBundle()
    bundle.findings.append(_finding(status))
    record = _exception(exception)
    if record is not None:
        bundle.exceptions.append(record)

    IntegrityValidator(now=NOW).validate(bundle)

    issues = [i for i in bundle.issues if i.code == "accepted-risk-without-exception"]
    assert [(i.level, i.entity_id) for i in issues] == ([("warning", FINDING_ID)] if warned else [])


def test_validate_reports_an_accepted_risk_finding_with_no_exception(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    shutil.copytree(DEMO, workspace)
    sarif_path = workspace / "findings" / "code-scanning.sarif"
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    sarif["runs"][0]["results"][0]["properties"]["status"] = "accepted_risk"
    sarif_path.write_text(json.dumps(sarif), encoding="utf-8")

    result = runner.invoke(cli_app, ["validate", str(workspace)], env={"COLUMNS": "400"})

    assert result.exit_code == 0, result.output
    assert "accepted-risk-without-exception" in result.output
