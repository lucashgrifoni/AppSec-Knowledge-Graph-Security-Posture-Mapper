"""Integration tests for WorkspaceLoader (P0-09b)."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.workspace import WorkspaceLayout
from appsec_kg.application.workspace_loader import WorkspaceLoader

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _layout() -> WorkspaceLayout:
    return WorkspaceLayout(root=DEMO.resolve())


def test_loader_returns_entities_without_derived_edges() -> None:
    """The loader must not call the deriver; it only emits the edges parsers carry natively."""
    loader = WorkspaceLoader()
    bundle = loader.load(_layout())
    assert len(bundle.applications) == 3
    assert len(bundle.repositories) == 5
    assert len(bundle.findings) == 4
    # SBOM / OSV parsers carry their own edges natively (artifact_has_dependency,
    # repo_has_dependency, dependency_has_vulnerability). Derived edges
    # (app_has_repository, app_has_finding, etc.) belong to RelationshipDeriver.
    edge_types = {r.type.value for r in bundle.relationships}
    assert "app_has_repository" not in edge_types
    assert "app_has_finding" not in edge_types
    # But native parser edges should already be there.
    assert "artifact_has_dependency" in edge_types
    assert "dependency_has_vulnerability" in edge_types


def test_loader_load_then_controls_then_releases() -> None:
    """Controls and releases are exposed as separate calls so IngestService can fit OpenCRE between them."""
    loader = WorkspaceLoader()
    bundle = loader.load(_layout())
    assert len(bundle.controls) == 0  # not loaded yet
    loader.load_controls(_layout(), bundle)
    assert len(bundle.controls) >= 1
    loader.load_releases(_layout(), bundle)
    assert len(bundle.releases) >= 1


def test_loader_with_minimal_workspace(tmp_path: Path) -> None:
    """An empty workspace returns an empty bundle plus the 'missing optional file' warnings."""
    empty = tmp_path / "empty-ws"
    empty.mkdir()
    bundle = WorkspaceLoader().load(WorkspaceLayout(root=empty))
    assert bundle.applications == []
    assert bundle.repositories == []
    assert bundle.findings == []
    # Warning about missing owners.yaml is non-fatal.
    assert any(issue.code == "missing-file" for issue in bundle.issues)


def test_loader_runs_are_deterministic() -> None:
    """Running the loader twice on the same workspace produces equivalent bundles."""
    loader1 = WorkspaceLoader()
    bundle1 = loader1.load(_layout())
    loader2 = WorkspaceLoader()
    bundle2 = loader2.load(_layout())
    assert sorted(a.id for a in bundle1.applications) == sorted(a.id for a in bundle2.applications)
    assert sorted(f.id for f in bundle1.findings) == sorted(f.id for f in bundle2.findings)


def _issues(bundle, code: str) -> list:  # noqa: ANN001
    return [issue for issue in bundle.issues if issue.code == code]


def test_loader_warns_when_applications_yaml_is_missing(tmp_path: Path) -> None:
    """No application means nothing is scored and two gate rules have nothing to measure."""
    empty = tmp_path / "empty-ws"
    empty.mkdir()

    bundle = WorkspaceLoader().load(WorkspaceLayout(root=empty))

    missing = [i for i in _issues(bundle, "missing-file") if "applications.yaml" in i.message]
    assert len(missing) == 1
    assert missing[0].level == "warning"
    assert missing[0].source_path == "catalog/applications.yaml"


def test_loader_warns_when_no_findings_source_is_present(tmp_path: Path) -> None:
    """A CI job whose findings artifact never downloaded must not look like a clean scan."""
    workspace = tmp_path / "ws"
    (workspace / "catalog").mkdir(parents=True)
    (workspace / "catalog" / "applications.yaml").write_text(
        'applications:\n  - id: app:a\n    name: A\n    observed_at: "2026-04-01T00:00:00Z"\n',
        encoding="utf-8",
    )

    bundle = WorkspaceLoader().load(WorkspaceLayout(root=workspace))

    warnings = _issues(bundle, "no-findings-sources")
    assert len(warnings) == 1
    assert warnings[0].level == "warning"
    assert warnings[0].source_path == "findings"
    assert not [i for i in _issues(bundle, "missing-file") if "applications.yaml" in i.message]


def test_a_findings_source_with_no_results_is_not_a_missing_source(tmp_path: Path) -> None:
    """A SARIF file that reports nothing is a clean scan, not an absent one."""
    workspace = tmp_path / "ws"
    (workspace / "findings").mkdir(parents=True)
    (workspace / "findings" / "semgrep.sarif").write_text(
        '{"version": "2.1.0", "runs": []}', encoding="utf-8"
    )

    bundle = WorkspaceLoader().load(WorkspaceLayout(root=workspace))

    assert bundle.findings == []
    assert _issues(bundle, "no-findings-sources") == []


def test_loader_raises_neither_warning_on_the_demo_workspace() -> None:
    bundle = WorkspaceLoader().load(_layout())

    assert _issues(bundle, "no-findings-sources") == []
    assert not [i for i in _issues(bundle, "missing-file") if "applications.yaml" in i.message]
