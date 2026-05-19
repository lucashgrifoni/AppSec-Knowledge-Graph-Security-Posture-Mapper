"""Typed relationships (graph edges) with provenance."""

from __future__ import annotations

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
