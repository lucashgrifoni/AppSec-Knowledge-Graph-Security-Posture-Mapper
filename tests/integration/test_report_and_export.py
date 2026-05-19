"""Integration tests for ReportService and CSV exporter."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.report_service import ReportService
from appsec_kg.infrastructure.exporters.csv_exporter import export_csv_bundle

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _graph():
    bundle = IngestService().ingest(DEMO_WORKSPACE)
    return GraphService().build(bundle)


def test_report_contains_required_sections() -> None:
    report = ReportService().render_markdown(_graph())
    for heading in [
        "# Security Posture Report",
        "## Executive summary",
        "## Top risks",
        "## Score per application",
        "## Findings by application",
        "## Ownership gaps",
        "## Release readiness",
        "## Control coverage",
        "## Appendix - data sources",
    ]:
        assert heading in report, f"report missing section: {heading!r}"


def test_report_mentions_known_risks() -> None:
    report = ReportService().render_markdown(_graph())
    # Critical finding + critical dep exposures should surface prominently.
    assert "Hardcoded secret detected" in report
    assert "log4j-compat" in report or "lodash-compat" in report
    # Grade badge should appear
    assert "grade" in report.lower()


def test_csv_export_writes_all_expected_files(tmp_path: Path) -> None:
    graph = _graph()
    written = export_csv_bundle(graph, tmp_path)
    names = {p.name for p in written}
    for expected in [
        "applications.csv",
        "repositories.csv",
        "findings.csv",
        "dependencies.csv",
        "vulnerabilities.csv",
        "scores.csv",
    ]:
        assert expected in names, f"missing CSV: {expected}"

    # one CSV per query
    queries_dir = tmp_path / "queries"
    assert queries_dir.is_dir()
    query_files = list(queries_dir.glob("*.csv"))
    # One CSV per query in the catalog. P0-01 added `epss-prioritized-findings`,
    # P0-02 added `kev-exposed-applications`, P0-03 added `vex-suppressed-vulnerabilities`.
    assert len(query_files) == 13


def test_csv_files_have_headers(tmp_path: Path) -> None:
    export_csv_bundle(_graph(), tmp_path)
    apps_text = (tmp_path / "applications.csv").read_text(encoding="utf-8")
    assert apps_text.splitlines()[0].startswith("application_id,application_name")
    scores_text = (tmp_path / "scores.csv").read_text(encoding="utf-8")
    assert "grade" in scores_text.splitlines()[0]
