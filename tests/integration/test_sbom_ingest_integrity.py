"""SBOM ingestion must not lose inventory, and must not lie about its coverage.

The demo workspace ships only CycloneDX documents, so `test_sbom_entities.py` asserts the
SPDX half of the behaviour against an empty set — it passes whether or not the SPDX parser
emits anything. These tests build workspaces on purpose instead.

Two defects are pinned:

* **Silent inventory loss.** `metadata.component` is optional in CycloneDX and routinely
  omitted by container and OS-package scanners. Such a document used to be skipped whole,
  so none of its components reached the graph — every SCA-derived scoring rule then saw an
  empty inventory and the application scored better than reality, with no issue raised.
* **Colliding SBOM ids.** The id was keyed on `metadata.component`, so two documents
  describing the same component (one per release, per build, or per environment) collapsed
  into one node while `graph.json` metadata still counted both.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.application import workspace_loader
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.enums import EntityKind, RelationshipType

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
FIXTURES = ROOT / "tests" / "fixtures"
NOW = datetime(2026, 4, 24, tzinfo=UTC)
DEMO_CYCLONEDX = sorted(p.name for p in (DEMO / "sbom").glob("*.cyclonedx.json"))

# Edges the scorer walks to reach an application's vulnerable dependencies
# (APP_HAS_REPOSITORY -> REPO_HAS_DEPENDENCY -> DEPENDENCY_HAS_VULNERABILITY).
_SCORED_SCA_EDGES = (
    RelationshipType.REPO_HAS_DEPENDENCY,
    RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
)

SPDX_DOC = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "checkout-service",
    "documentNamespace": "https://example.invalid/spdx/checkout-service",
    "packages": [
        {
            "SPDXID": "SPDXRef-Package-requests",
            "name": "requests",
            "versionInfo": "2.31.0",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:pypi/requests@2.31.0",
                }
            ],
        }
    ],
}


def _ingest(workspace: Path):
    bundle = IngestService(now=NOW).ingest(workspace)
    return bundle, GraphService().build(bundle)


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    target = tmp_path / "ws"
    shutil.copytree(DEMO, target)
    return target


def _sbom_dir(workspace: Path) -> Path:
    return workspace / "sbom"


def _first_cyclonedx(workspace: Path) -> Path:
    return sorted(_sbom_dir(workspace).glob("*.cyclonedx.json"))[0]


def _issue_codes(bundle) -> set[str]:  # noqa: ANN001 - ParsedBundle
    return {issue.code for issue in bundle.issues}


def _strip_metadata_component(path: Path) -> None:
    doc = json.loads(path.read_text(encoding="utf-8"))
    assert doc["metadata"].pop("component", None), "fixture must declare metadata.component"
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")


def _enriched_scores(workspace: Path) -> dict[str, tuple[int, str]]:
    """Score the workspace the way the README Quickstart does (EPSS + KEV enrichment)."""
    bundle = IngestService(now=NOW).ingest(
        workspace,
        epss_feed_path=FIXTURES / "epss_demo.csv",
        kev_feed_path=FIXTURES / "kev_demo.json",
    )
    graph = GraphService().build(bundle)
    return {
        s.application_id: (s.score(), s.grade())
        for s in ScoringService(now=NOW).score_applications(graph)
    }


def _scored_sca_edges(workspace: Path) -> set[tuple[str, str, str]]:
    _, graph = _ingest(workspace)
    return {
        (edge.type.value, edge.source_id, edge.target_id)
        for rel_type in _SCORED_SCA_EDGES
        for edge in graph.edges_by_type(rel_type)
    }


# ------------------------------------------------------------- inventory preservation


def test_cyclonedx_without_metadata_component_keeps_its_components(workspace: Path) -> None:
    baseline_bundle, baseline_graph = _ingest(workspace)
    baseline_deps = {d.id for d in baseline_graph.nodes_by_kind(EntityKind.DEPENDENCY)}

    target = _first_cyclonedx(workspace)
    doc = json.loads(target.read_text(encoding="utf-8"))
    declared = len(doc.get("components") or [])
    assert declared, "fixture must declare components for this test to mean anything"
    doc["metadata"].pop("component", None)
    target.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    bundle, graph = _ingest(workspace)
    deps = {d.id for d in graph.nodes_by_kind(EntityKind.DEPENDENCY)}

    assert deps == baseline_deps, "components were dropped with metadata.component"
    assert "sbom-no-metadata-component" in _issue_codes(bundle)
    assert len(baseline_bundle.issues) < len(bundle.issues)


def test_cyclonedx_without_metadata_component_still_emits_the_sbom(workspace: Path) -> None:
    target = _first_cyclonedx(workspace)
    doc = json.loads(target.read_text(encoding="utf-8"))
    doc["metadata"].pop("component", None)
    target.write_text(json.dumps(doc, indent=2), encoding="utf-8")

    _, graph = _ingest(workspace)
    sboms = {s.id: s for s in graph.nodes_by_kind(EntityKind.SBOM)}

    expected_id = f"sbom:cyclonedx:{target.name}"
    assert expected_id in sboms
    # No artifact to bind to, so no edge and no artifact_id — but the document is recorded.
    assert sboms[expected_id].artifact_id is None


@pytest.mark.parametrize("sbom_name", DEMO_CYCLONEDX)
def test_cyclonedx_without_metadata_component_keeps_its_scored_edges(
    workspace: Path, sbom_name: str
) -> None:
    """The application is named by `metadata.properties`, not by `metadata.component`.

    Keeping the component nodes is not enough: the scorer only reaches a dependency through
    REPO_HAS_DEPENDENCY and its vulnerabilities through DEPENDENCY_HAS_VULNERABILITY. Dropping
    those edges left the inventory as orphan nodes that no rule could see.
    """
    baseline = _scored_sca_edges(workspace)
    assert baseline, "fixture must produce scored SCA edges for this test to mean anything"

    _strip_metadata_component(_sbom_dir(workspace) / sbom_name)

    assert _scored_sca_edges(workspace) == baseline


@pytest.mark.parametrize("sbom_name", DEMO_CYCLONEDX)
def test_cyclonedx_without_metadata_component_scores_the_same(
    workspace: Path, sbom_name: str
) -> None:
    """Omitting an optional CycloneDX field must not make an application look safer.

    Before the fix, stripping `metadata.component` from payments-api moved Payments API from
    0/F to 95/A and marketing-site (which shares a dependency) from 50/D to 100/A.
    """
    baseline = _enriched_scores(workspace)

    _strip_metadata_component(_sbom_dir(workspace) / sbom_name)

    assert _enriched_scores(workspace) == baseline


# ----------------------------------------------------------------------- id collisions


def test_two_sboms_for_the_same_component_both_survive(workspace: Path) -> None:
    source = _first_cyclonedx(workspace)
    doc = json.loads(source.read_text(encoding="utf-8"))
    twin = json.loads(json.dumps(doc))
    twin["components"] = [
        {
            "type": "library",
            "name": "brand-new-lib",
            "version": "9.9.9",
            "purl": "pkg:pypi/brand-new-lib@9.9.9",
            "bom-ref": "brand-new-lib@9.9.9",
        }
    ]
    twin_path = _sbom_dir(workspace) / "zz-twin.cyclonedx.json"
    twin_path.write_text(json.dumps(twin, indent=2), encoding="utf-8")

    bundle, graph = _ingest(workspace)
    sboms = graph.nodes_by_kind(EntityKind.SBOM)

    on_disk = len(list(_sbom_dir(workspace).glob("*.cyclonedx.json")))
    assert len(sboms) == on_disk, "an SBOM document was silently dropped"
    assert len(bundle.sbom_documents) == len(sboms), "metadata over-reports SBOM coverage"
    assert f"sbom:cyclonedx:{twin_path.name}" in {s.id for s in sboms}


def test_sbom_ids_are_derived_from_the_document_not_the_component(workspace: Path) -> None:
    _, graph = _ingest(workspace)
    ids = {s.id for s in graph.nodes_by_kind(EntityKind.SBOM)}
    expected = {f"sbom:cyclonedx:{p.name}" for p in _sbom_dir(workspace).glob("*.cyclonedx.json")}
    assert ids == expected


def test_colliding_sbom_id_drops_only_the_sbom_node(
    workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ids derive from distinct file names, so a collision cannot happen with the real parsers.

    The guard stays as protection against a future change to id derivation; force a
    collision to pin what it does and what its warning claims.
    """
    real_parse = workspace_loader.parse_cyclonedx

    def colliding_parse(path: Path, **kwargs):  # noqa: ANN202 - mirrors parse_cyclonedx
        result = real_parse(path, **kwargs)
        result.sbom = result.sbom.model_copy(update={"id": "sbom:cyclonedx:collision"})
        return result

    baseline_deps = {d.id for d in _ingest(workspace)[1].nodes_by_kind(EntityKind.DEPENDENCY)}
    monkeypatch.setattr(workspace_loader, "parse_cyclonedx", colliding_parse)

    bundle, graph = _ingest(workspace)

    duplicates = [i for i in bundle.issues if i.code == "sbom-duplicate-id"]
    assert len(duplicates) == len(DEMO_CYCLONEDX) - 1
    assert len(graph.nodes_by_kind(EntityKind.SBOM)) == 1
    # Only the Sbom node is dropped: every document still contributes its artifact and inventory.
    assert len(graph.nodes_by_kind(EntityKind.ARTIFACT)) == len(DEMO_CYCLONEDX)
    assert {d.id for d in graph.nodes_by_kind(EntityKind.DEPENDENCY)} == baseline_deps
    message = duplicates[0].message
    assert "not added to the graph" not in message, "warning overstates what is dropped"
    assert "Sbom node" in message
    assert "still ingested" in message


# ------------------------------------------------------------------------------- SPDX


def test_spdx_document_emits_an_sbom_entity(workspace: Path) -> None:
    """The demo workspace has no SPDX file, so this half was never actually exercised."""
    spdx_path = _sbom_dir(workspace) / "checkout-service.spdx.json"
    spdx_path.write_text(json.dumps(SPDX_DOC, indent=2), encoding="utf-8")

    _, graph = _ingest(workspace)
    sboms = graph.nodes_by_kind(EntityKind.SBOM)
    formats = {s.sbom_format for s in sboms}

    assert formats == {"cyclonedx", "spdx"}, f"expected both formats, got {formats}"
    spdx_sbom = next(s for s in sboms if s.sbom_format == "spdx")
    assert spdx_sbom.id == f"sbom:spdx:{spdx_path.name}"
    assert "spdx:spdx:" not in spdx_sbom.id, "id carries a doubled segment"
    assert spdx_sbom.spec_version == "SPDX-2.3"
    assert spdx_sbom.component_count == 1
    assert spdx_sbom.document_digest is not None
    assert spdx_sbom.document_digest.startswith("sha256:")


# --------------------------------------------------------------------- artifact_id


def test_sbom_carries_the_artifact_it_describes(workspace: Path) -> None:
    """`artifact_id` is published in the JSON Schema, so consumers read it directly."""
    _, graph = _ingest(workspace)
    sboms = graph.nodes_by_kind(EntityKind.SBOM)
    artifact_ids = {a.id for a in graph.nodes_by_kind(EntityKind.ARTIFACT)}
    edges = {
        (e.source_id, e.target_id)
        for e in graph.edges_by_type(RelationshipType.SBOM_DESCRIBES_ARTIFACT)
    }

    assert sboms
    for sbom in sboms:
        assert sbom.artifact_id is not None, f"{sbom.id} does not name its artifact"
        assert sbom.artifact_id in artifact_ids
        # The node field and the edge must agree.
        assert (sbom.id, sbom.artifact_id) in edges
