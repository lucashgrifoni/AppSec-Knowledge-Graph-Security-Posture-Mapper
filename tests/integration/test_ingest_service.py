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


# ------------------------------------------------------------ validate's file table
#
# `validate` listed the fixed catalog files, SARIF and CycloneDX only. Scanner output,
# `findings/sources.yaml`, SPDX, OSV and VEX were parsed and counted under "Parsed
# entities" (`vex_statements 1` on the demo) while the file table never named them.

FIXTURES = Path(__file__).resolve().parents[2] / "tests" / "fixtures"


def _file_table(output: str) -> dict[str, str]:
    """Map each path in validate's "Workspace files" table to its status."""
    rows: dict[str, str] = {}
    lines = output.splitlines()
    start = next(i for i, line in enumerate(lines) if "Workspace files" in line)
    for line in lines[start + 1 :]:
        if "Parsed entities" in line:
            break
        cells = [c.strip() for c in line.replace("│", "|").split("|")]
        cells = [c for c in cells if c]
        if len(cells) == 2 and cells[0] != "Path":
            rows[cells[0]] = cells[1]
    return rows


def test_cli_validate_lists_every_file_the_loader_reads(tmp_path: Path) -> None:
    workspace = tmp_path / "ws"
    shutil.copytree(DEMO_WORKSPACE, workspace)
    for scanner_file in sorted((FIXTURES / "scanners").iterdir()):
        shutil.copy(scanner_file, workspace / "findings" / scanner_file.name)
    spdx = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "checkout-service",
        "documentNamespace": "https://example.invalid/spdx/checkout-service",
        "packages": [],
    }
    (workspace / "sbom" / "checkout-service.spdx.json").write_text(
        json.dumps(spdx), encoding="utf-8"
    )
    # A file name is printed literally, not read as Rich markup.
    (workspace / "findings" / "[bold]extra.sarif").write_text(
        '{"version": "2.1.0", "runs": []}', encoding="utf-8"
    )
    # Files no loader pattern matches: parsed by nothing, so listed by nothing.
    (workspace / "findings" / "notes.txt").write_text("x", encoding="utf-8")
    (workspace / "sbom" / "readme.json").write_text("{}", encoding="utf-8")
    (workspace / "vex" / "notes.json").write_text("{}", encoding="utf-8")
    (workspace / "catalog" / "services.yaml").unlink()

    result = runner.invoke(app, ["validate", str(workspace)], env={"COLUMNS": "400"})

    assert result.exit_code == 0, result.output
    assert _file_table(result.output) == {
        "catalog/applications.yaml": "found",
        "catalog/owners.yaml": "found",
        "catalog/repositories.yaml": "found",
        "catalog/services.yaml": "missing",
        "pipelines/pipelines.yaml": "found",
        "controls/policies.yaml": "found",
        "controls/controls.yaml": "found",
        "controls/exceptions.yaml": "found",
        "releases/releases.yaml": "found",
        "findings/[bold]extra.sarif": "found",
        "findings/code-scanning.sarif": "found",
        "sbom/marketing-site.cyclonedx.json": "found",
        "sbom/payments-api.cyclonedx.json": "found",
        "sbom/checkout-service.spdx.json": "found",
        "findings/osv/osv-payments-api.json": "found",
        "findings/marketing-site.trivy.json": "found",
        "findings/admin-portal.grype.json": "found",
        "findings/marketing-site.gitleaks.json": "found",
        "findings/legacy-docs.dependabot.json": "found",
        "findings/sources.yaml": "found",
        "vex/marketing-site.vex.json": "found",
    }


def test_cli_validate_file_table_matches_the_demo_counts() -> None:
    """Each VEX, OSV and SBOM file counted under "Parsed entities" has its own row."""
    result = runner.invoke(app, ["validate", str(DEMO_WORKSPACE)], env={"COLUMNS": "400"})

    assert result.exit_code == 0, result.output
    rows = _file_table(result.output)
    counts = IngestService().ingest(DEMO_WORKSPACE).counts()
    assert sum(1 for path in rows if path.startswith("sbom/")) == counts["sbom_documents"]
    assert counts["vex_statements"] == 1
    assert "vex/marketing-site.vex.json" in rows
    assert "findings/osv/osv-payments-api.json" in rows
