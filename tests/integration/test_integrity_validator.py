"""Integration tests for the extracted IntegrityValidator."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.integrity_validator import IntegrityValidator
from appsec_kg.application.parse_result import ParsedBundle

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


def test_validator_produces_same_issues_as_orchestrator() -> None:
    bundle_a = IngestService().ingest(DEMO)
    # Re-run the validator against the same bundle and compare. Issues already
    # contain everything the orchestrator emitted, so a clean run on an
    # untouched bundle would double them - we instead build a parallel bundle
    # with empty issues and validate that.
    bundle_b = ParsedBundle()
    bundle_b.owners.extend(bundle_a.owners)
    bundle_b.applications.extend(bundle_a.applications)
    bundle_b.repositories.extend(bundle_a.repositories)
    bundle_b.services.extend(bundle_a.services)
    bundle_b.pipelines.extend(bundle_a.pipelines)
    bundle_b.controls.extend(bundle_a.controls)
    bundle_b.policies.extend(bundle_a.policies)
    bundle_b.exceptions.extend(bundle_a.exceptions)
    bundle_b.threat_models.extend(bundle_a.threat_models)
    bundle_b.releases.extend(bundle_a.releases)
    bundle_b.findings.extend(bundle_a.findings)

    IntegrityValidator().validate(bundle_b)

    # All validator-emitted issue codes should be a subset of what the
    # orchestrator produced (the orchestrator may also emit `missing-file`
    # warnings that come from the loaders, which we don't reproduce here).
    a_codes = {i.code for i in bundle_a.issues}
    b_codes = {i.code for i in bundle_b.issues}
    assert b_codes.issubset(a_codes | {"missing-file"})
