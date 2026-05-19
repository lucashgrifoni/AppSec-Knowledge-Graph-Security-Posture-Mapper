"""Integration tests for RelationshipDeriver (P0-09b)."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.relationship_deriver import RelationshipDeriver
from appsec_kg.application.workspace import WorkspaceLayout
from appsec_kg.application.workspace_loader import WorkspaceLoader
from appsec_kg.domain.enums import RelationshipType

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def _loaded_bundle():
    loader = WorkspaceLoader()
    layout = WorkspaceLayout(root=DEMO.resolve())
    bundle = loader.load(layout)
    loader.load_controls(layout, bundle)
    loader.load_releases(layout, bundle)
    return bundle


def test_deriver_adds_canonical_edges() -> None:
    bundle = _loaded_bundle()
    edges_before = {r.id for r in bundle.relationships}
    RelationshipDeriver().derive(bundle)
    edges_after = {r.id for r in bundle.relationships}

    new_edges = edges_after - edges_before
    new_types = {r.type for r in bundle.relationships if r.id in new_edges}
    # Smoke: must add the high-level catalog edges that no parser carries natively.
    assert RelationshipType.APP_HAS_REPOSITORY in new_types
    assert RelationshipType.APP_HAS_FINDING in new_types
    assert RelationshipType.APP_HAS_EXPOSURE in new_types
    assert RelationshipType.OWNS in new_types


def test_deriver_emits_vex_edges_when_statements_present() -> None:
    bundle = _loaded_bundle()
    RelationshipDeriver().derive(bundle)
    types = {r.type for r in bundle.relationships}
    if bundle.vex_statements:
        assert RelationshipType.VEX_AFFECTS_VULNERABILITY in types


def test_deriver_creates_environment_and_exposure_entities() -> None:
    bundle = _loaded_bundle()
    assert bundle.exposures == []
    assert bundle.environments == []
    RelationshipDeriver().derive(bundle)
    assert any(exp.target_id.startswith("app:") for exp in bundle.exposures)
    assert any(env.id.startswith("env:") for env in bundle.environments)


def test_deriver_two_runs_double_the_edges() -> None:
    """Deriver appends without dedup; running twice doubles. IngestService relies on a single derive."""
    bundle = _loaded_bundle()
    RelationshipDeriver().derive(bundle)
    count_first = len(bundle.relationships)
    RelationshipDeriver().derive(bundle)
    count_second = len(bundle.relationships)
    assert count_second > count_first
