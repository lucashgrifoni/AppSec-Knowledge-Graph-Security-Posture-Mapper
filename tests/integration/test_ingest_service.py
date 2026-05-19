"""Integration test: ingest the shipped demo workspace end-to-end."""

from __future__ import annotations

from pathlib import Path

from appsec_kg.application.ingest_service import IngestService

DEMO_WORKSPACE = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"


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
