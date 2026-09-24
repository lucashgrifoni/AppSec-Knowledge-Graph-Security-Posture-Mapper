"""NetworkX-backed knowledge graph adapter.

The graph holds entities as nodes and relationships as edges of a
:class:`networkx.MultiDiGraph`. Multiple edges with different
``RelationshipType`` values between the same pair of nodes are supported.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from datetime import UTC, datetime
from typing import Any

import networkx as nx

from appsec_kg import __version__ as package_version
from appsec_kg.application.parse_result import ParsedBundle, ValidationIssue
from appsec_kg.domain.entities import (
    SCHEMA_VERSION,
    Entity,
    entity_from_dict,
)
from appsec_kg.domain.enums import EntityKind, RelationshipType
from appsec_kg.domain.relationships import Relationship
from appsec_kg.infrastructure.parsers._common import input_errors_as_parse_error

GRAPH_SCHEMA_VERSION = "1.0.0"


class SecurityGraph:
    """Thin domain-aware wrapper around :class:`networkx.MultiDiGraph`."""

    def __init__(self) -> None:
        self._graph: nx.MultiDiGraph = nx.MultiDiGraph()
        self._entities: dict[str, Entity] = {}
        self._edges: dict[str, Relationship] = {}

    # --- mutation ------------------------------------------------------

    def add_entity(self, entity: Entity) -> None:
        existing = self._entities.get(entity.id)
        if existing is not None:
            return
        self._entities[entity.id] = entity
        self._graph.add_node(
            entity.id,
            kind=entity.kind.value,
            name=entity.name,
        )

    def add_relationship(self, edge: Relationship) -> None:
        if edge.id in self._edges:
            return
        self._edges[edge.id] = edge
        self._graph.add_edge(
            edge.source_id,
            edge.target_id,
            key=edge.id,
            type=edge.type.value,
        )

    # --- lookups -------------------------------------------------------

    @property
    def entities(self) -> dict[str, Entity]:
        return self._entities

    @property
    def relationships(self) -> dict[str, Relationship]:
        return self._edges

    def entity(self, entity_id: str) -> Entity | None:
        return self._entities.get(entity_id)

    def nodes_by_kind(self, kind: EntityKind) -> list[Entity]:
        return [e for e in self._entities.values() if e.kind is kind]

    def edges_by_type(self, rel_type: RelationshipType) -> list[Relationship]:
        return [e for e in self._edges.values() if e.type is rel_type]

    def outgoing(
        self,
        source_id: str,
        rel_type: RelationshipType | None = None,
    ) -> Iterator[Relationship]:
        if source_id not in self._graph:
            return iter(())
        for _, _, key in self._graph.out_edges(source_id, keys=True):
            edge = self._edges[key]
            if rel_type is None or edge.type is rel_type:
                yield edge

    def incoming(
        self,
        target_id: str,
        rel_type: RelationshipType | None = None,
    ) -> Iterator[Relationship]:
        if target_id not in self._graph:
            return iter(())
        for _, _, key in self._graph.in_edges(target_id, keys=True):
            edge = self._edges[key]
            if rel_type is None or edge.type is rel_type:
                yield edge

    def neighbors_out(
        self, source_id: str, rel_type: RelationshipType | None = None
    ) -> list[Entity]:
        results: list[Entity] = []
        seen: set[str] = set()
        for edge in self.outgoing(source_id, rel_type):
            if edge.target_id in seen:
                continue
            target = self._entities.get(edge.target_id)
            if target is not None:
                results.append(target)
                seen.add(edge.target_id)
        return results

    # --- serialization -------------------------------------------------

    def to_dict(self, *, metadata: dict[str, Any] | None = None) -> dict[str, Any]:
        nodes = []
        for entity_id in sorted(self._entities):
            nodes.append(self._entities[entity_id].model_dump(mode="json"))
        edges = []
        for edge_id in sorted(self._edges):
            edges.append(self._edges[edge_id].model_dump(mode="json"))
        return {
            "schema_version": GRAPH_SCHEMA_VERSION,
            "domain_schema_version": SCHEMA_VERSION,
            "generator": {"name": "appsec-kg", "version": package_version},
            "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
            "metadata": metadata or {},
            "nodes": nodes,
            "edges": edges,
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any], *, source: object = None) -> SecurityGraph:
        """Rebuild a graph from :meth:`to_dict` output.

        A node or edge that does not validate raises a ParseError naming ``source`` (the
        file it came from, when known) and its position, e.g. ``nodes[12]``.
        """
        graph = cls()
        for idx, node in enumerate(payload.get("nodes") or []):
            with input_errors_as_parse_error(source, f"nodes[{idx}]"):
                if not isinstance(node, dict):
                    raise TypeError(f"expected a JSON object, got {type(node).__name__}")
                graph.add_entity(entity_from_dict(node))
        for idx, edge in enumerate(payload.get("edges") or []):
            with input_errors_as_parse_error(source, f"edges[{idx}]"):
                graph.add_relationship(Relationship.model_validate(edge))
        return graph


def build_graph_from_bundle(bundle: ParsedBundle) -> SecurityGraph:
    """Pour a :class:`ParsedBundle` into a :class:`SecurityGraph`."""
    graph = SecurityGraph()
    for entities in _entity_lists(bundle):
        for entity in entities:
            graph.add_entity(entity)
    for edge in bundle.relationships:
        graph.add_relationship(edge)
    return graph


def _entity_lists(bundle: ParsedBundle) -> Iterable[list[Entity]]:
    return [
        bundle.owners,
        bundle.applications,
        bundle.repositories,
        bundle.services,
        bundle.pipelines,
        bundle.artifacts,
        bundle.dependencies,
        bundle.vulnerabilities,
        bundle.findings,
        bundle.controls,
        bundle.policies,
        bundle.exceptions,
        bundle.releases,
        bundle.evidence,
        bundle.threat_models,
        bundle.environments,
        bundle.exposures,
        bundle.vex_statements,
        bundle.sbom_documents,
    ]


def graph_metadata_from_bundle(bundle: ParsedBundle, *, workspace_root: str) -> dict[str, Any]:
    return {
        "workspace_root": workspace_root,
        "counts": bundle.counts(),
        "issues": [_issue_to_dict(issue) for issue in bundle.issues],
    }


def _issue_to_dict(issue: ValidationIssue) -> dict[str, Any]:
    return {
        "level": issue.level,
        "code": issue.code,
        "message": issue.message,
        "source_path": issue.source_path,
        "entity_id": issue.entity_id,
    }
