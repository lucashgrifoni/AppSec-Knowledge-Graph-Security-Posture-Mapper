"""Integration test: ingest the shipped demo workspace end-to-end."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

from appsec_kg.application.ingest_service import IngestService
from appsec_kg.presentation.cli import app

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"

runner = CliRunner()


def test_ingest_demo_workspace_succeeds() -> None:
    service = IngestService()
    bundle = service.ingest(DEMO_WORKSPACE)

    counts = bundle.counts()
    assert counts["applications"] == 3
    assert counts["repositories"] == 5
    assert counts["findings"] == 4
    # 3 from CycloneDX + 2 OSV records (sqlalchemy and a non-overlapping urllib3-related GHSA).
    assert counts["vulnerabilities"] == 5
    assert counts["controls"] == 4
    assert counts["policies"] == 3
    assert counts["exceptions"] == 2
    assert counts["releases"] == 3
    assert counts["threat_models"] == 1
    # Deterministic relationship count protects against regressions.
    assert counts["relationships"] > 0


def test_ingest_detects_ownership_gaps() -> None:
    bundle = IngestService().ingest(DEMO_WORKSPACE)

    codes = [issue.code for issue in bundle.issues]
    assert "repo-no-owner" in codes
    assert "repo-owner-unresolved" in codes
    assert not bundle.has_errors(), bundle.issues


def test_ingest_is_deterministic() -> None:
    first = IngestService().ingest(DEMO_WORKSPACE)
    second = IngestService().ingest(DEMO_WORKSPACE)
    assert [r.id for r in first.relationships] == [r.id for r in second.relationships]


# ------------------------------------------------------- no findings source at all
#
# The `no-findings-sources` warning used to be raised only by `WorkspaceLoader.load()`,
# which no command calls: `validate` and `ingest` run the loader phases one by one through
# `IngestService`, which skipped it. A workspace whose findings artifact never arrived was
# therefore reported by neither command.


def _workspace_without_findings(tmp_path: Path) -> Path:
    """The demo workspace with its only findings file (the SARIF) removed."""
    workspace = tmp_path / "ws"
    shutil.copytree(DEMO_WORKSPACE, workspace)
    sarif = sorted((workspace / "findings").glob("*.sarif"))
    assert [p.name for p in sarif] == ["code-scanning.sarif"]
    sarif[0].unlink()
    return workspace


def _codes(issues) -> list[str]:  # noqa: ANN001
    return [issue.code for issue in issues]


def test_ingest_warns_when_no_findings_source_is_present(tmp_path: Path) -> None:
    bundle = IngestService().ingest(_workspace_without_findings(tmp_path))

    warnings = [i for i in bundle.issues if i.code == "no-findings-sources"]
    assert len(warnings) == 1
    assert warnings[0].level == "warning"
    assert warnings[0].source_path == "findings"
    assert bundle.findings == []


def test_ingest_raises_no_no_findings_sources_warning_on_the_demo_workspace() -> None:
    assert "no-findings-sources" not in _codes(IngestService().ingest(DEMO_WORKSPACE).issues)


def test_cli_validate_prints_the_no_findings_sources_warning(tmp_path: Path) -> None:
    workspace = _workspace_without_findings(tmp_path)

    # Wide enough that Rich does not fold the code column of the issue table.
    result = runner.invoke(app, ["validate", str(workspace)], env={"COLUMNS": "400"})

    assert result.exit_code == 0, result.output
    assert "no-findings-sources" in result.output


def test_cli_ingest_records_the_no_findings_sources_warning_in_graph_metadata(
    tmp_path: Path,
) -> None:
    workspace = _workspace_without_findings(tmp_path)
    graph_path = tmp_path / "graph.json"

    result = runner.invoke(app, ["ingest", str(workspace), "--out", str(graph_path)])

    assert result.exit_code == 0, result.output
    metadata = json.loads(graph_path.read_text(encoding="utf-8"))["metadata"]
    assert "no-findings-sources" in [issue["code"] for issue in metadata["issues"]]
