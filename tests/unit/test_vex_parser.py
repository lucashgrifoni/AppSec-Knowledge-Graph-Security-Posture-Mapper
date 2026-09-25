"""Unit tests for the VEX parser (CycloneDX VEX 1.5 and OpenVEX)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.domain.enums import VexJustification, VexState
from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.vex_parser import parse_vex

INGESTED_AT = datetime(2026, 5, 19, 12, 0, 0, tzinfo=UTC)


def _write(tmp_path: Path, name: str, payload: object) -> Path:
    target = tmp_path / name
    target.write_text(json.dumps(payload), encoding="utf-8")
    return target


def test_cyclonedx_vex_not_affected(tmp_path: Path) -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {
            "timestamp": "2026-05-01T12:00:00Z",
            "component": {"name": "payments-api"},
            "tools": [{"vendor": "Acme Sec"}],
        },
        "vulnerabilities": [
            {
                "id": "CVE-2024-1234",
                "analysis": {
                    "state": "not_affected",
                    "justification": "vulnerable_code_not_in_execute_path",
                    "response": ["will_not_fix"],
                },
                "affects": [{"ref": "pkg:pypi/something@1.0"}],
            }
        ],
    }
    path = _write(tmp_path, "x.vex.json", payload)
    statements = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/x.vex.json")
    assert len(statements) == 1
    stmt = statements[0]
    assert stmt.state is VexState.NOT_AFFECTED
    assert stmt.justification is VexJustification.VULNERABLE_CODE_NOT_IN_EXECUTE_PATH
    assert stmt.statement_format == "cyclonedx_vex"
    assert stmt.issuer == "Acme Sec"
    assert stmt.affected_target_id == "pkg:pypi/something@1.0"


def test_openvex_statement(tmp_path: Path) -> None:
    payload = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "author": "security@example.com",
        "timestamp": "2026-04-10T00:00:00Z",
        "statements": [
            {
                "vulnerability": {"name": "CVE-2024-9999"},
                "status": "fixed",
                "products": [{"@id": "pkg:pypi/app@2.0.0"}],
            }
        ],
    }
    path = _write(tmp_path, "x.openvex.json", payload)
    statements = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/x.openvex.json")
    assert len(statements) == 1
    stmt = statements[0]
    assert stmt.state is VexState.FIXED
    assert stmt.statement_format == "openvex"
    assert stmt.issuer == "security@example.com"
    assert stmt.affected_vulnerability_id == "CVE-2024-9999"


def test_invalid_format_raises(tmp_path: Path) -> None:
    payload = {"foo": "bar"}
    path = _write(tmp_path, "weird.vex.json", payload)
    with pytest.raises(ParseError):
        parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/weird.vex.json")


def test_malformed_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "broken.vex.json"
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ParseError):
        parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/broken.vex.json")


def test_statement_without_state_is_skipped(tmp_path: Path) -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {},
        "vulnerabilities": [
            {"id": "CVE-X", "analysis": {"justification": "component_not_present"}},
        ],
    }
    path = _write(tmp_path, "no-state.vex.json", payload)
    statements = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/no-state.vex.json")
    assert statements == []


def test_multiple_statements_preserve_order(tmp_path: Path) -> None:
    payload = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "author": "sec",
        "timestamp": "2026-01-01T00:00:00Z",
        "statements": [
            {"vulnerability": {"name": "CVE-1"}, "status": "not_affected"},
            {"vulnerability": {"name": "CVE-2"}, "status": "affected"},
            {"vulnerability": {"name": "CVE-3"}, "status": "under_investigation"},
        ],
    }
    path = _write(tmp_path, "multi.openvex.json", payload)
    statements = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/multi.openvex.json")
    assert [s.state for s in statements] == [
        VexState.NOT_AFFECTED,
        VexState.AFFECTED,
        VexState.UNDER_INVESTIGATION,
    ]


def test_missing_file_returns_empty_list(tmp_path: Path) -> None:
    statements = parse_vex(
        tmp_path / "missing.vex.json", ingested_at=INGESTED_AT, source_path="vex/missing.vex.json"
    )
    assert statements == []


def test_invalid_state_value_skipped(tmp_path: Path) -> None:
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": {},
        "vulnerabilities": [
            {"id": "CVE-X", "analysis": {"state": "totally-bogus"}},
        ],
    }
    path = _write(tmp_path, "bad-state.vex.json", payload)
    statements = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/bad-state.vex.json")
    assert statements == []


@pytest.mark.parametrize(
    ("metadata", "product_id"),
    [
        pytest.param(
            {
                "properties": [{"name": "application_id", "value": "app:payments-api"}],
                "component": {"bom-ref": "urn:uuid:1", "name": "payments"},
            },
            "app:payments-api",
            id="application-id-property",
        ),
        pytest.param(
            {"component": {"bom-ref": "app:payments-api", "name": "payments-api"}},
            "app:payments-api",
            id="component-bom-ref",
        ),
        pytest.param({"component": {"name": "payments-api"}}, "payments-api", id="component-name"),
        pytest.param({}, None, id="no-product"),
    ],
)
def test_cyclonedx_vex_records_the_product_its_document_describes(
    tmp_path: Path, metadata: dict, product_id: str | None
) -> None:
    """The product scopes the statement; `affects` still names the component."""
    payload = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "metadata": metadata,
        "vulnerabilities": [
            {
                "id": "CVE-2024-1234",
                "analysis": {"state": "not_affected"},
                "affects": [{"ref": "pkg:pypi/something@1.0"}],
            }
        ],
    }
    path = _write(tmp_path, "scoped.vex.json", payload)
    [stmt] = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/scoped.vex.json")
    assert stmt.product_id == product_id
    assert stmt.affected_target_id == "pkg:pypi/something@1.0"


def test_openvex_statement_names_its_product_as_the_target(tmp_path: Path) -> None:
    payload = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "author": "sec",
        "statements": [
            {
                "vulnerability": {"name": "CVE-1"},
                "status": "not_affected",
                "products": [{"@id": "app:payments-api"}],
            }
        ],
    }
    path = _write(tmp_path, "p.openvex.json", payload)
    [stmt] = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/p.openvex.json")
    assert stmt.product_id is None
    assert stmt.affected_target_id == "app:payments-api"


_CDX_ONE_CVE = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "metadata": {},
    "vulnerabilities": [{"id": "CVE-2024-1234", "analysis": {"state": "not_affected"}}],
}
_OPENVEX_ONE_CVE = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "author": "sec",
    "statements": [{"vulnerability": {"name": "CVE-2024-1234"}, "status": "not_affected"}],
}


@pytest.mark.parametrize(
    ("payload", "suffix", "prefix"),
    [
        pytest.param(_CDX_ONE_CVE, ".vex.json", "vex:cdx", id="cyclonedx-vex"),
        pytest.param(_OPENVEX_ONE_CVE, ".openvex.json", "vex:openvex", id="openvex-without-id"),
    ],
)
def test_a_generated_statement_id_names_its_file(
    tmp_path: Path, payload: dict, suffix: str, prefix: str
) -> None:
    """Ids were `<prefix>:<vulnerability>:<index>`: two files listing one CVE first collided,
    and the graph kept only the first statement."""
    ids = []
    for stem in ("marketing-site", "payments-api"):
        path = _write(tmp_path, f"{stem}{suffix}", payload)
        [stmt] = parse_vex(path, ingested_at=INGESTED_AT, source_path=f"vex/{stem}{suffix}")
        ids.append(stmt.id)

    assert ids == [
        f"{prefix}:marketing-site{suffix}:CVE-2024-1234:0",
        f"{prefix}:payments-api{suffix}:CVE-2024-1234:0",
    ]


def test_an_openvex_statement_keeps_its_own_id(tmp_path: Path) -> None:
    payload = {
        **_OPENVEX_ONE_CVE,
        "statements": [
            {
                "@id": "https://example.com/vex/1",
                "vulnerability": {"name": "CVE-2024-1234"},
                "status": "not_affected",
            }
        ],
    }
    path = _write(tmp_path, "a.openvex.json", payload)
    [stmt] = parse_vex(path, ingested_at=INGESTED_AT, source_path="vex/a.openvex.json")
    assert stmt.id == "https://example.com/vex/1"
