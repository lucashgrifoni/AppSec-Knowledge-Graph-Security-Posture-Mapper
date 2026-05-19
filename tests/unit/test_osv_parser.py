"""Unit tests for the OSV parser."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.domain.enums import Severity
from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.osv_parser import parse_osv

INGESTED_AT = datetime(2026, 5, 19, 12, 0, 0, tzinfo=UTC)


def _write(tmp_path: Path, name: str, payload: object) -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload), encoding="utf-8")
    return target


def test_single_record_with_cvss_v3(tmp_path: Path) -> None:
    record = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "aliases": ["CVE-2024-1234"],
        "summary": "Auth bypass in widget",
        "details": "Long description.",
        "published": "2024-01-15T00:00:00Z",
        "severity": [{"type": "CVSS_V3", "score": 9.1}],
        "affected": [
            {
                "package": {
                    "name": "widget",
                    "ecosystem": "PyPI",
                    "purl": "pkg:pypi/widget@1.2.0",
                },
                "versions": ["1.2.0"],
            }
        ],
    }
    path = _write(tmp_path, "single.json", record)
    result = parse_osv(path, ingested_at=INGESTED_AT, source_path="findings/osv/single.json")

    assert len(result.vulnerabilities) == 1
    v = result.vulnerabilities[0]
    assert v.id == "vuln:GHSA-aaaa-bbbb-cccc"
    assert v.cve_id == "CVE-2024-1234"
    assert v.ghsa_id == "GHSA-aaaa-bbbb-cccc"
    assert v.severity is Severity.CRITICAL
    assert result.package_to_vuln_ids == {"dep:pkg:pypi/widget@1.2.0": ["vuln:GHSA-aaaa-bbbb-cccc"]}


def test_batch_array_with_db_specific_cvss(tmp_path: Path) -> None:
    records = [
        {
            "id": "OSV-2024-0001",
            "aliases": [],
            "severity": [],
            "database_specific": {"cvss": 5.5},
            "affected": [
                {
                    "package": {"name": "left-pad", "ecosystem": "npm"},
                    "versions": ["0.1.0"],
                }
            ],
        },
        {
            "id": "OSV-2024-0002",
            "aliases": ["CVE-2024-2222"],
            "severity": [],
            "database_specific": {"cvss": {"score": 8.2}},
            "affected": [
                {
                    "package": {"name": "left-pad", "ecosystem": "npm"},
                    "versions": ["0.1.0"],
                }
            ],
        },
    ]
    path = _write(tmp_path, "batch.json", records)
    result = parse_osv(path, ingested_at=INGESTED_AT, source_path="findings/osv/batch.json")

    severities = [v.severity for v in result.vulnerabilities]
    assert severities == [Severity.MEDIUM, Severity.HIGH]
    assert result.package_to_vuln_ids == {
        "dep:npm:left-pad@0.1.0": ["vuln:OSV-2024-0001", "vuln:OSV-2024-0002"]
    }


def test_vulns_wrapper_object(tmp_path: Path) -> None:
    payload = {
        "vulns": [
            {
                "id": "GHSA-zzzz-yyyy-xxxx",
                "summary": "Wrapper",
                "severity": [],
                "affected": [],
            }
        ]
    }
    path = _write(tmp_path, "wrapper.json", payload)
    result = parse_osv(path, ingested_at=INGESTED_AT, source_path="findings/osv/wrapper.json")
    assert len(result.vulnerabilities) == 1
    assert result.package_to_vuln_ids == {}


def test_withdrawn_records_are_skipped(tmp_path: Path) -> None:
    record = {
        "id": "GHSA-old",
        "withdrawn": "2024-06-01T00:00:00Z",
        "severity": [],
        "affected": [],
    }
    path = _write(tmp_path, "withdrawn.json", record)
    result = parse_osv(path, ingested_at=INGESTED_AT, source_path="findings/osv/withdrawn.json")
    assert result.vulnerabilities == []


def test_malformed_json_raises_parse_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not-json", encoding="utf-8")
    with pytest.raises(ParseError):
        parse_osv(path, ingested_at=INGESTED_AT, source_path="findings/osv/broken.json")


def test_unsupported_layout_raises_parse_error(tmp_path: Path) -> None:
    path = _write(tmp_path, "weird.json", {"unexpected": True})
    with pytest.raises(ParseError):
        parse_osv(path, ingested_at=INGESTED_AT, source_path="findings/osv/weird.json")


def test_missing_file_returns_empty_result(tmp_path: Path) -> None:
    result = parse_osv(tmp_path / "missing.json", ingested_at=INGESTED_AT, source_path="x")
    assert result.vulnerabilities == []
    assert result.package_to_vuln_ids == {}
