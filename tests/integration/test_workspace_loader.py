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
    assert sorted(a.id for a in bundle1.applications) == sorted(
        a.id for a in bundle2.applications
    )
    assert sorted(f.id for f in bundle1.findings) == sorted(f.id for f in bundle2.findings)
