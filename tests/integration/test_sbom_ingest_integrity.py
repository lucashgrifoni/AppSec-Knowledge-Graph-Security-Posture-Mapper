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

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.domain.enums import EntityKind, RelationshipType

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
NOW = datetime(2026, 4, 24, tzinfo=UTC)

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
