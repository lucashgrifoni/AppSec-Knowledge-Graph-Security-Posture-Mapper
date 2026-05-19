"""Typed relationships (graph edges) with provenance."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from appsec_kg.domain.entities import SCHEMA_VERSION, Provenance
from appsec_kg.domain.enums import ConfidenceLevel, RelationshipType


class Relationship(BaseModel):
    """A typed, provenance-carrying edge between two entities."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., description="Canonical edge id, typically '{type}:{source}->{target}'.")
    type: RelationshipType
    source_id: str = Field(..., description="id of the origin entity")
    target_id: str = Field(..., description="id of the destination entity")
    schema_version: str = Field(default=SCHEMA_VERSION)
    properties: dict[str, str | int | float | bool] = Field(default_factory=dict)
    observed_at: datetime
    confidence: ConfidenceLevel = ConfidenceLevel.HIGH
    provenance: Provenance


def make_relationship_id(rel_type: RelationshipType, source_id: str, target_id: str) -> str:
    """Deterministic id for an edge; used to deduplicate during ingestion."""
    return f"{rel_type.value}:{source_id}->{target_id}"


def make_edge(
    rel_type: RelationshipType,
    source_id: str,
    target_id: str,
    *,
    observed_at: datetime,
    provenance: Provenance,
    properties: Mapping[str, str | int | float | bool] | None = None,
) -> Relationship:
    """Build a :class:`Relationship` with the canonical id and `HIGH` confidence.

    Used by ``WorkspaceLoader`` and ``RelationshipDeriver`` so the edge-construction
    logic lives in the domain layer rather than being duplicated across services.
    """
    return Relationship(
        id=make_relationship_id(rel_type, source_id, target_id),
        type=rel_type,
        source_id=source_id,
        target_id=target_id,
        observed_at=observed_at,
        confidence=ConfidenceLevel.HIGH,
        properties=dict(properties or {}),
        provenance=provenance,
    )
