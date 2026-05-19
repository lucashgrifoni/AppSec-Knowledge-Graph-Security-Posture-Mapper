"""Unit tests for the SPDX parser."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.spdx_parser import parse_spdx

INGESTED_AT = datetime(2026, 5, 19, 12, 0, 0, tzinfo=UTC)


def _write(tmp_path: Path, name: str, payload: object) -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload), encoding="utf-8")
    return target


def test_spdx_2_3_with_packages(tmp_path: Path) -> None:
    payload = {
        "spdxVersion": "SPDX-2.3",
        "documentNamespace": "https://example.com/sboms/payments-api",
        "name": "payments-api",
        "packages": [
            {
                "name": "payments-api",
                "versionInfo": "SPDX-2.3",
            },
            {
                "name": "requests",
                "versionInfo": "2.31.0",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE_MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/requests@2.31.0",
                    }
                ],
            },
            {
                "name": "sqlalchemy",
                "versionInfo": "2.0.23",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE_MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": "pkg:pypi/sqlalchemy@2.0.23",
                    }
                ],
            },
        ],
    }
    path = _write(tmp_path, "payments-api.spdx.json", payload)
    result = parse_spdx(path, ingested_at=INGESTED_AT, source_path="sbom/payments-api.spdx.json")

    assert result.artifact is not None
    assert result.artifact.name == "payments-api"
    assert {d.package_name for d in result.dependencies} == {"requests", "sqlalchemy"}
    assert {d.purl for d in result.dependencies} == {
        "pkg:pypi/requests@2.31.0",
        "pkg:pypi/sqlalchemy@2.0.23",
    }


def test_spdx_without_purl(tmp_path: Path) -> None:
    payload = {
        "spdxVersion": "SPDX-2.3",
        "name": "demo",
        "packages": [
            {"name": "demo", "versionInfo": "1.0.0"},
            {"name": "left-pad", "versionInfo": "0.1.0"},
        ],
    }
    path = _write(tmp_path, "demo.spdx.json", payload)
    result = parse_spdx(path, ingested_at=INGESTED_AT, source_path="sbom/demo.spdx.json")
    assert len(result.dependencies) == 1
    dep = result.dependencies[0]
    assert dep.id == "dep:unknown:left-pad@0.1.0"
    assert dep.purl is None


def test_invalid_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.spdx.json"
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ParseError):
        parse_spdx(path, ingested_at=INGESTED_AT, source_path="x")


def test_packages_must_be_list(tmp_path: Path) -> None:
    payload = {"spdxVersion": "SPDX-2.3", "name": "x", "packages": "nope"}
    path = _write(tmp_path, "bad.spdx.json", payload)
    with pytest.raises(ParseError):
        parse_spdx(path, ingested_at=INGESTED_AT, source_path="x")


def test_missing_file(tmp_path: Path) -> None:
    result = parse_spdx(tmp_path / "missing.spdx.json", ingested_at=INGESTED_AT, source_path="x")
    assert result.artifact is None
    assert result.dependencies == []
