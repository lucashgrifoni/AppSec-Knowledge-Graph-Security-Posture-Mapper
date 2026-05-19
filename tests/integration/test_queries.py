"""Integration tests for the query catalog against the demo workspace."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.query_service import QueryService, UnknownQueryError
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


@pytest.fixture(scope="module")
def graph() -> SecurityGraph:
    bundle = IngestService().ingest(DEMO_WORKSPACE)
    return GraphService().build(bundle)


def test_repositories_without_owner_finds_both_intended_gaps(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "repositories-without-owner").rows
    ids = {row["repository_id"] for row in rows}
    assert {"repo:legacy-docs", "repo:internal-scripts"} == ids


def test_internet_facing_critical_dependencies(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "internet-facing-critical-dependencies").rows
    assert rows, "expected at least one internet-facing critical dep"
    apps = {row["application_id"] for row in rows}
    assert "app:payments-api" in apps
    assert "app:marketing-site" in apps
    assert "app:admin-portal" not in apps  # internal only


def test_pipelines_without_sbom(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "pipelines-without-sbom").rows
    ids = {row["pipeline_id"] for row in rows}
    assert ids == {"pipeline:admin-portal-ci"}


def test_critical_findings_without_control(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "critical-findings-without-control").rows
    assert len(rows) == 1
    assert rows[0]["application_id"] == "app:payments-api"


def test_apps_without_threat_model(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "apps-without-threat-model").rows
    ids = {row["application_id"] for row in rows}
    assert "app:admin-portal" in ids  # high criticality, no TM -> required
    assert "app:marketing-site" in ids  # medium -> optional but listed


def test_shared_vulnerable_dependencies(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "shared-vulnerable-dependencies").rows
    assert len(rows) == 1
    row = rows[0]
    assert row["package"] == "lodash-compat"
    assert row["application_count"] >= 2


def test_expired_exceptions(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "expired-exceptions").rows
    ids = {row["exception_id"] for row in rows}
    assert "exception:admin-portal-sqli" in ids


def test_control_coverage_marks_gaps(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "control-coverage").rows
    by_app = {row["application_id"]: row for row in rows}
    # admin-portal: high criticality, lacks Secrets + ThreatModel
    assert "Secrets" in by_app["app:admin-portal"]["missing"]
    assert "ThreatModel" in by_app["app:admin-portal"]["missing"]
    # payments-api: all four families covered
    assert by_app["app:payments-api"]["missing"] == ""


def test_posture_by_application(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "posture-by-application").rows
    by_app = {row["application_id"]: row for row in rows}
    assert by_app["app:payments-api"]["critical_findings"] >= 1
    assert by_app["app:payments-api"]["has_threat_model"] is True
    assert by_app["app:admin-portal"]["has_sbom_pipeline"] is False


def test_release_readiness_gaps(graph: SecurityGraph) -> None:
    rows = QueryService().run(graph, "release-readiness-gaps").rows
    by_release = {row["release_id"]: row for row in rows}
    assert "release:payments-api:2.3.0" not in by_release  # complete
    assert "threat-model" in by_release["release:admin-portal:1.0.0"]["missing_evidence"]
    assert "sbom" in by_release["release:marketing-site:3.1.0"]["missing_evidence"]


def test_query_service_rejects_unknown(graph: SecurityGraph) -> None:
    with pytest.raises(UnknownQueryError, match="unknown query"):
        QueryService().run(graph, "made-up-query")


def test_query_result_serialization_formats(graph: SecurityGraph) -> None:
    result = QueryService().run(graph, "pipelines-without-sbom")
    md = result.to_markdown()
    csv_out = result.to_csv()
    json_out = result.to_json()
    assert result.definition.name in md
    assert "pipeline_id,pipeline_name" in csv_out
    assert '"query"' in json_out
