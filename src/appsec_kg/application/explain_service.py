"""ExplainService: drill-down view of every fact and score factor on an entity.

``appsec-kg explain <entity_id>`` walks the graph from a single node and
surfaces:

- the entity itself with its provenance,
- inbound and outbound relationships,
- when the entity is an application, every ``ScoreFactor`` that contributed
  to its posture score, with the rule id and evidence.

This is the canonical "explainable scoring" entry point: each negative or
positive line in the score has a fact behind it, and the user can prove it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import Application
from appsec_kg.domain.enums import EntityKind, RelationshipType
from appsec_kg.domain.scoring import ApplicationScore, ScoreFactor
from appsec_kg.errors import AppSecKgError
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph


@dataclass
class RelationView:
    edge_id: str
    type: str
    other_id: str
    direction: str  # "out" | "in"


@dataclass
class ExplainResult:
    entity_id: str
    entity_kind: str
    entity_payload: dict[str, Any]
    outgoing: list[RelationView] = field(default_factory=list)
    incoming: list[RelationView] = field(default_factory=list)
    score: ApplicationScore | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "entity_kind": self.entity_kind,
            "entity": self.entity_payload,
            "outgoing": [
                {"edge_id": r.edge_id, "type": r.type, "target_id": r.other_id}
                for r in self.outgoing
            ],
            "incoming": [
                {"edge_id": r.edge_id, "type": r.type, "source_id": r.other_id}
                for r in self.incoming
            ],
            "score": self.score.to_dict() if self.score else None,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False, default=str)

    def to_markdown(self) -> str:
        lines = [
            f"# Explain `{self.entity_id}`",
            "",
            f"**Kind**: `{self.entity_kind}`",
        ]
        name = self.entity_payload.get("name")
        if name:
            lines.append(f"**Name**: {name}")
        lines.append("")
        lines.append("## Entity payload")
        lines.append("")
        lines.append("```json")
        lines.append(json.dumps(self.entity_payload, indent=2, ensure_ascii=False, default=str))
        lines.append("```")
        lines.append("")
        if self.outgoing:
            lines.append(f"## Outgoing relationships ({len(self.outgoing)})")
            lines.append("")
            for r in self.outgoing:
                lines.append(f"- `{r.type}` -> `{r.other_id}`")
            lines.append("")
        if self.incoming:
            lines.append(f"## Incoming relationships ({len(self.incoming)})")
            lines.append("")
            for r in self.incoming:
                lines.append(f"- `{r.type}` <- `{r.other_id}`")
            lines.append("")
        if self.score is not None:
            lines.append(f"## Posture score: {self.score.score()} (grade {self.score.grade()})")
            lines.append("")
            lines.append(
                f"Base **{self.score.base}** + bonuses **{self.score.applied_positive()}** "
                f"(raw {self.score.raw_positive()}, cap {self.score.bonus_cap}) + penalties "
                f"**{self.score.raw_negative()}**."
            )
            lines.append("")
            if self.score.negative_factors:
                lines.append("### Negative factors")
                lines.append("")
                lines.append("| Rule | Impact | Entity | Description | Evidence |")
                lines.append("| --- | --- | --- | --- | --- |")
                for f in self.score.negative_factors:
                    lines.append(_score_factor_row(f))
                lines.append("")
            if self.score.positive_factors:
                lines.append("### Positive factors")
                lines.append("")
                lines.append("| Rule | Impact | Entity | Description |")
                lines.append("| --- | --- | --- | --- |")
                for f in self.score.positive_factors:
                    lines.append(
                        f"| {f.rule_id} | +{f.impact} | `{f.related_entity_id or ''}` | {f.description} |"
                    )
                lines.append("")
        return "\n".join(lines) + "\n"


def _score_factor_row(factor: ScoreFactor) -> str:
    evidence = ", ".join(f"{k}={v}" for k, v in factor.evidence.items() if v)
    return (
        f"| {factor.rule_id} | {factor.impact:+d} | `{factor.related_entity_id or ''}` "
        f"| {factor.description} | {evidence} |"
    )


class ExplainService:
    """Build an :class:`ExplainResult` for a single entity by id."""

    def __init__(self, *, scoring: ScoringService | None = None) -> None:
        self._scoring = scoring or ScoringService()

    def explain(self, graph: SecurityGraph, entity_id: str) -> ExplainResult:
        entity = graph.entity(entity_id)
        if entity is None:
            raise AppSecKgError(
                f"entity not found: {entity_id}",
                code="ENTITY_NOT_FOUND",
                hint=(
                    "Use `appsec-kg query <graph.json> <name>` to list entities. "
                    "Ids are case-sensitive."
                ),
            )

        result = ExplainResult(
            entity_id=entity_id,
            entity_kind=entity.kind.value,
            entity_payload=entity.model_dump(mode="json"),
        )

        for rel_type in RelationshipType:
            for edge in graph.outgoing(entity_id, rel_type):
                result.outgoing.append(
                    RelationView(
                        edge_id=edge.id,
                        type=rel_type.value,
                        other_id=edge.target_id,
                        direction="out",
                    )
                )
            for edge in graph.incoming(entity_id, rel_type):
                result.incoming.append(
                    RelationView(
                        edge_id=edge.id,
                        type=rel_type.value,
                        other_id=edge.source_id,
                        direction="in",
                    )
                )

        if isinstance(entity, Application) or entity.kind is EntityKind.APPLICATION:
            for score in self._scoring.score_applications(graph):
                if score.application_id == entity_id:
                    result.score = score
                    break
        return result


__all__ = ["ExplainResult", "ExplainService", "RelationView"]
