"""Unit tests for individual parsers."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.domain.enums import FindingStatus, Severity
from appsec_kg.infrastructure.parsers._common import ParseError
from appsec_kg.infrastructure.parsers.catalog_parser import (
    parse_applications,
    parse_owners,
    parse_repositories,
)
from appsec_kg.infrastructure.parsers.cyclonedx_parser import parse_cyclonedx
from appsec_kg.infrastructure.parsers.sarif_parser import parse_sarif

NOW = datetime(2026, 4, 24, tzinfo=UTC)


def _write(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def test_parse_owners_minimum(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "owners.yaml",
        """
owners:
  - id: owner:a
    name: Team A
    team: team-a
    observed_at: "2026-04-01T00:00:00Z"
""".strip(),
    )
    owners = parse_owners(path, ingested_at=NOW, source_path="catalog/owners.yaml")
    assert len(owners) == 1
    assert owners[0].team == "team-a"


def test_parse_applications_rejects_invalid_enum(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "applications.yaml",
        """
applications:
  - id: app:x
    name: X
    criticality: mega
    observed_at: "2026-04-01T00:00:00Z"
""".strip(),
    )
    with pytest.raises(ParseError, match="criticality"):
        parse_applications(path, ingested_at=NOW, source_path="catalog/applications.yaml")


def test_parse_repositories_optional_owner(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "repositories.yaml",
        """
repositories:
  - id: repo:owned
    name: owned
    owner_id: owner:team
    observed_at: "2026-04-01T00:00:00Z"
  - id: repo:orphan
    name: orphan
    observed_at: "2026-04-01T00:00:00Z"
""".strip(),
    )
    repos = parse_repositories(path, ingested_at=NOW, source_path="catalog/repositories.yaml")
    assert repos[0].owner_id == "owner:team"
    assert repos[1].owner_id is None


def test_parse_sarif_maps_severity_and_status(tmp_path: Path) -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "semgrep",
                        "rules": [
                            {
                                "id": "rule.critical",
                                "shortDescription": {"text": "Critical rule"},
                                "properties": {"security-severity": "9.9"},
                            }
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "rule.critical",
                        "level": "error",
                        "message": {"text": "bad thing"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": "a.py"},
                                    "region": {"startLine": 10},
                                }
                            }
                        ],
                        "properties": {"application_id": "app:x", "status": "resolved"},
                    }
                ],
            }
        ],
    }
    path = tmp_path / "a.sarif"
    path.write_text(json.dumps(sarif), encoding="utf-8")
    findings = parse_sarif(path, ingested_at=NOW, source_path="findings/a.sarif")
    assert len(findings) == 1
    assert findings[0].severity is Severity.CRITICAL
    assert findings[0].finding_status is FindingStatus.RESOLVED
    assert findings[0].location == "a.py:10"


def test_parse_sarif_level_fallback(tmp_path: Path) -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "bandit", "rules": []}},
                "results": [
                    {"ruleId": "r1", "level": "warning", "message": {"text": "m"}},
                ],
            }
        ],
    }
    path = tmp_path / "b.sarif"
    path.write_text(json.dumps(sarif), encoding="utf-8")
    findings = parse_sarif(path, ingested_at=NOW, source_path="findings/b.sarif")
    assert findings[0].severity is Severity.MEDIUM
    assert findings[0].finding_status is FindingStatus.OPEN


def test_parse_cyclonedx_extracts_dependencies_and_vulnerabilities(tmp_path: Path) -> None:
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "component": {"bom-ref": "app:x", "type": "application", "name": "x", "version": "1"},
            "properties": [{"name": "application_id", "value": "app:x"}],
        },
        "components": [
            {
                "bom-ref": "pkg:pypi/foo@1.0",
                "type": "library",
                "name": "foo",
                "version": "1.0",
                "purl": "pkg:pypi/foo@1.0",
            }
        ],
        "vulnerabilities": [
            {
                "id": "CVE-2026-0001",
                "ratings": [{"severity": "high"}],
                "cwes": [79],
                "affects": [{"ref": "pkg:pypi/foo@1.0"}],
            }
        ],
    }
    path = tmp_path / "x.cyclonedx.json"
    path.write_text(json.dumps(sbom), encoding="utf-8")

    result = parse_cyclonedx(path, ingested_at=NOW, source_path="sbom/x.cyclonedx.json")
    assert result.artifact is not None
    assert result.artifact.application_id == "app:x"
    assert len(result.dependencies) == 1
    assert result.dependencies[0].ecosystem == "pypi"
    assert len(result.vulnerabilities) == 1
    assert result.vulnerabilities[0].severity is Severity.HIGH
    assert list(result.dependency_to_vulnerabilities) == ["dep:pkg:pypi/foo@1.0"]


def test_parse_cyclonedx_rejects_non_cyclonedx(tmp_path: Path) -> None:
    path = tmp_path / "bad.cyclonedx.json"
    path.write_text(json.dumps({"bomFormat": "SPDX"}), encoding="utf-8")
    with pytest.raises(ParseError, match="unsupported bomFormat"):
        parse_cyclonedx(path, ingested_at=NOW, source_path="sbom/bad.cyclonedx.json")
