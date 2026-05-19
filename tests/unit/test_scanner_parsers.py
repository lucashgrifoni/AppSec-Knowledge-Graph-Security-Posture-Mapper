"""Unit tests for Trivy, Grype, gitleaks, Dependabot parsers."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.domain.enums import Severity
from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.scanner_parsers import (
    parse_dependabot_alerts,
    parse_gitleaks,
    parse_grype,
    parse_trivy,
)

INGESTED_AT = datetime(2026, 5, 19, 12, 0, 0, tzinfo=UTC)


def _write(tmp_path: Path, name: str, payload: object) -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload), encoding="utf-8")
    return target


def test_trivy_extracts_vulnerability_and_finding(tmp_path: Path) -> None:
    payload = {
        "Results": [
            {
                "Target": "requirements.txt",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2024-1234",
                        "Title": "Demo trivy CVE",
                        "Description": "synthetic",
                        "Severity": "HIGH",
                        "PkgName": "requests",
                        "InstalledVersion": "2.31.0",
                        "CVSS": {
                            "nvd": {
                                "V3Score": 7.5,
                                "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                            }
                        },
                    }
                ],
            }
        ]
    }
    path = _write(tmp_path, "scan.trivy.json", payload)
    result = parse_trivy(path, ingested_at=INGESTED_AT, source_path="findings/scan.trivy.json")
    assert len(result.vulnerabilities) == 1
    v = result.vulnerabilities[0]
    assert v.cve_id == "CVE-2024-1234"
    assert v.cvss_base == 7.5
    assert v.severity is Severity.HIGH
    assert len(result.findings) == 1
    assert result.findings[0].tool == "trivy"


def test_grype_extracts_match(tmp_path: Path) -> None:
    payload = {
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2024-9999",
                    "severity": "Critical",
                    "description": "demo",
                    "cvss": [
                        {
                            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                            "metrics": {"baseScore": 9.8},
                            "version": "3.1",
                        }
                    ],
                },
                "artifact": {
                    "name": "openssl",
                    "version": "3.0.0",
                    "purl": "pkg:deb/debian/openssl@3.0.0",
                },
            }
        ]
    }
    path = _write(tmp_path, "scan.grype.json", payload)
    result = parse_grype(path, ingested_at=INGESTED_AT, source_path="findings/scan.grype.json")
    assert len(result.vulnerabilities) == 1
    v = result.vulnerabilities[0]
    assert v.severity is Severity.CRITICAL
    assert v.cvss_base == 9.8
    assert v.cvss_version == "3.1"
    assert "dep:pkg:deb/debian/openssl@3.0.0" in result.package_to_vuln_ids


def test_gitleaks_emits_high_severity_finding(tmp_path: Path) -> None:
    payload = [
        {
            "RuleID": "aws-access-token",
            "Description": "AWS access token found",
            "File": "src/leak.py",
            "StartLine": 42,
            "Commit": "abc123",
        }
    ]
    path = _write(tmp_path, "scan.gitleaks.json", payload)
    result = parse_gitleaks(
        path, ingested_at=INGESTED_AT, source_path="findings/scan.gitleaks.json"
    )
    assert len(result.findings) == 1
    finding = result.findings[0]
    assert finding.tool == "gitleaks"
    assert finding.severity is Severity.HIGH
    assert finding.location == "src/leak.py:42"


def test_gitleaks_non_list_raises(tmp_path: Path) -> None:
    payload = {"not": "a list"}
    path = _write(tmp_path, "bad.gitleaks.json", payload)
    with pytest.raises(ParseError):
        parse_gitleaks(path, ingested_at=INGESTED_AT, source_path="x")


def test_dependabot_alerts_extract_cvss(tmp_path: Path) -> None:
    payload = [
        {
            "number": 7,
            "security_advisory": {
                "summary": "Demo Dependabot advisory",
                "severity": "high",
                "identifiers": [
                    {"type": "CVE", "value": "CVE-2024-7777"},
                    {"type": "GHSA", "value": "GHSA-xxxx-yyyy-zzzz"},
                ],
                "cvss": {
                    "score": 7.4,
                    "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
                },
                "published_at": "2024-08-10T00:00:00Z",
            },
            "dependency": {
                "package": {"name": "django", "ecosystem": "pip"},
                "manifest_path": "requirements.txt",
            },
        }
    ]
    path = _write(tmp_path, "alerts.dependabot.json", payload)
    result = parse_dependabot_alerts(
        path, ingested_at=INGESTED_AT, source_path="findings/alerts.dependabot.json"
    )
    assert len(result.vulnerabilities) == 1
    v = result.vulnerabilities[0]
    assert v.cve_id == "CVE-2024-7777"
    assert v.ghsa_id == "GHSA-xxxx-yyyy-zzzz"
    assert v.cvss_base == 7.4
    assert v.cvss_version == "3.1"
    assert "dep:pip:django" in result.package_to_vuln_ids


def test_missing_files_return_empty(tmp_path: Path) -> None:
    for parser in (parse_trivy, parse_grype, parse_gitleaks, parse_dependabot_alerts):
        result = parser(tmp_path / "nope.json", ingested_at=INGESTED_AT, source_path="x")
        assert result.findings == []
        assert result.vulnerabilities == []
