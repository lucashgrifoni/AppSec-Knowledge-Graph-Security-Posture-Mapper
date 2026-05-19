"""Unit tests for the domain layer (entities, relationships, enums)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from appsec_kg.domain.entities import (
    Application,
    Finding,
    Provenance,
    Repository,
    entity_from_dict,
)
from appsec_kg.domain.enums import (
    ConfidenceLevel,
    Criticality,
    EntityKind,
    Environment,
    ExposureType,
    FindingStatus,
    RelationshipType,
    Severity,
)
from appsec_kg.domain.relationships import Relationship, make_relationship_id


def _prov() -> Provenance:
    return Provenance(
        source="test-fixture",
        source_path=None,
        ingested_at=datetime(2026, 4, 24, tzinfo=UTC),
        parser="test",
    )


def test_application_roundtrip_json() -> None:
    app_entity = Application(
        id="app:payments-api",
        name="Payments API",
        criticality=Criticality.HIGH,
        owner_id="owner:payments-team",
        exposure=ExposureType.INTERNET_FACING,
        environments=[Environment.PRODUCTION],
        observed_at=datetime(2026, 4, 1, tzinfo=UTC),
        provenance=_prov(),
    )

    payload = app_entity.model_dump(mode="json")
    assert payload["kind"] == "application"
    assert payload["criticality"] == "high"
    assert payload["exposure"] == "internet_facing"

    restored = entity_from_dict(payload)
    assert isinstance(restored, Application)
    assert restored.id == "app:payments-api"
    assert restored.criticality is Criticality.HIGH


def test_entity_rejects_id_with_spaces() -> None:
    with pytest.raises(ValidationError):
        Application(
            id="app payments-api",
            name="Payments API",
            observed_at=datetime(2026, 4, 1, tzinfo=UTC),
            provenance=_prov(),
        )


def test_entity_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError):
        Application.model_validate(
            {
                "id": "app:x",
                "kind": "application",
                "name": "X",
                "observed_at": "2026-04-01T00:00:00+00:00",
                "provenance": _prov().model_dump(mode="json"),
                "unexpected_field": "boom",
            }
        )


def test_finding_carries_severity_and_status() -> None:
    finding = Finding(
        id="finding:sarif:semgrep:001",
        name="Insecure deserialization",
        severity=Severity.HIGH,
        finding_status=FindingStatus.OPEN,
        tool="semgrep",
        rule_id="python.lang.security.insecure-pickle",
        repository_id="repo:payments-api",
        observed_at=datetime(2026, 4, 10, tzinfo=UTC),
        provenance=_prov(),
    )
    assert finding.severity is Severity.HIGH
    assert finding.finding_status is FindingStatus.OPEN


def test_relationship_deterministic_id() -> None:
    edge_id = make_relationship_id(
        RelationshipType.APP_HAS_REPOSITORY, "app:payments-api", "repo:payments-api"
    )
    assert edge_id == "app_has_repository:app:payments-api->repo:payments-api"

    edge = Relationship(
        id=edge_id,
        type=RelationshipType.APP_HAS_REPOSITORY,
        source_id="app:payments-api",
        target_id="repo:payments-api",
        observed_at=datetime(2026, 4, 1, tzinfo=UTC),
        confidence=ConfidenceLevel.HIGH,
        provenance=_prov(),
    )
    assert edge.type is RelationshipType.APP_HAS_REPOSITORY


def test_entity_from_dict_unknown_kind() -> None:
    with pytest.raises(ValueError, match="unknown entity kind"):
        entity_from_dict(
            {
                "id": "x",
                "kind": "not-a-kind",
                "name": "X",
                "observed_at": "2026-04-01T00:00:00+00:00",
                "provenance": _prov().model_dump(mode="json"),
            }
        )


def test_repository_defaults() -> None:
    repo = Repository(
        id="repo:payments-api",
        name="payments-api",
        observed_at=datetime(2026, 4, 1, tzinfo=UTC),
        provenance=_prov(),
    )
    assert repo.default_branch == "main"
    assert repo.kind is EntityKind.REPOSITORY
