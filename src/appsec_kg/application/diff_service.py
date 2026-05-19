"""DiffService: compute the delta between two ``graph.json`` snapshots.

Produces a structured :class:`DiffResult` covering node additions/removals,
edge additions/removals, per-application score deltas, and a regression
verdict that powers the CLI ``appsec-kg diff`` command.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import Finding, Vulnerability
from appsec_kg.domain.enums import EntityKind, Severity
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

FailOn = Literal["never", "regressions", "any-change"]

# Fields that move every run (timestamps, ingestion bookkeeping) and should be
# ignored when comparing nodes for "interesting" changes.
_VOLATILE_FIELDS: frozenset[str] = frozenset(
    {
        "observed_at",
        "first_seen_at",
        "last_seen_at",
        "schema_version",
    }
)
_VOLATILE_PROVENANCE_FIELDS: frozenset[str] = frozenset({"ingested_at", "parser_version"})


@dataclass(frozen=True)
class DiffEntry:
    kind: str
    entity_kind: str | None
    entity_id: str
    summary: str
    before: dict[str, Any] | None = None
    after: dict[str, Any] | None = None
    severity: str = "info"


@dataclass
class DiffResult:
    base_path: Path
    head_path: Path
    entries: list[DiffEntry] = field(default_factory=list)
    score_deltas: list[dict[str, Any]] = field(default_factory=list)

    def regressions(self) -> list[DiffEntry]:
        return [
            entry
            for entry in self.entries
            if entry.severity in ("regression", "critical_regression")
        ]

    def has_regressions(self) -> bool:
        return bool(self.regressions())

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_path": str(self.base_path),
            "head_path": str(self.head_path),
            "entries": [
                {
                    "kind": e.kind,
                    "entity_kind": e.entity_kind,
                    "entity_id": e.entity_id,
                    "summary": e.summary,
                    "before": e.before,
                    "after": e.after,
                    "severity": e.severity,
                }
                for e in self.entries
            ],
            "score_deltas": self.score_deltas,
        }

    def to_markdown(self) -> str:
        parts = [
            f"# Diff: {self.base_path} -> {self.head_path}",
            "",
        ]
        if self.score_deltas:
            parts.append("## Score delta")
            parts.append("")
            parts.append("| Application | Before | After | Delta | Grade |")
            parts.append("| --- | --- | --- | --- | --- |")
            for delta in self.score_deltas:
                grade = (
                    f"{delta['grade_before']} -> {delta['grade_after']}"
                    if delta["grade_before"] != delta["grade_after"]
                    else delta["grade_before"]
                )
                parts.append(
                    f"| {delta['application_name']} | {delta['score_before']} | "
                    f"{delta['score_after']} | {delta['delta']:+d} | {grade} |"
                )
            parts.append("")

        regressions = self.regressions()
        if regressions:
            parts.append("## Regressions")
            parts.append("")
            for entry in regressions:
                parts.append(f"- **{entry.kind}** `{entry.entity_id}` - {entry.summary}")
            parts.append("")

        for kind_label, kind_key in (
            ("Nodes added", "node_added"),
            ("Nodes removed", "node_removed"),
            ("Nodes changed", "node_changed"),
            ("Edges added", "edge_added"),
            ("Edges removed", "edge_removed"),
        ):
            kind_entries = [e for e in self.entries if e.kind == kind_key]
            if not kind_entries:
                continue
            parts.append(f"## {kind_label} ({len(kind_entries)})")
            parts.append("")
            for entry in kind_entries[:50]:
                parts.append(f"- `{entry.entity_id}` - {entry.summary}")
            if len(kind_entries) > 50:
                parts.append(f"- _...and {len(kind_entries) - 50} more_")
            parts.append("")
        return "\n".join(parts) + "\n"


def _entity_to_dict(entity: Any) -> dict[str, Any]:
    payload = entity.model_dump(mode="json")
    for field_name in _VOLATILE_FIELDS:
        payload.pop(field_name, None)
    provenance = payload.get("provenance")
    if isinstance(provenance, dict):
        for field_name in _VOLATILE_PROVENANCE_FIELDS:
            provenance.pop(field_name, None)
    return payload


class DiffService:
    """Compare two ``graph.json`` snapshots and surface meaningful deltas."""

    def __init__(self, *, scoring: ScoringService | None = None) -> None:
        self._scoring = scoring or ScoringService()

    def diff(self, base_path: Path, head_path: Path) -> DiffResult:
        graph_service = GraphService()
        base_graph = graph_service.load(base_path)
        head_graph = graph_service.load(head_path)
        result = DiffResult(base_path=base_path, head_path=head_path)

        self._diff_nodes(base_graph, head_graph, result)
        self._diff_edges(base_graph, head_graph, result)
        self._diff_scores(base_graph, head_graph, result)
        return result

    def _diff_nodes(self, base: SecurityGraph, head: SecurityGraph, result: DiffResult) -> None:
        base_by_id = dict(base.entities)
        head_by_id = dict(head.entities)
        for entity_id in sorted(set(head_by_id) - set(base_by_id)):
            entity = head_by_id[entity_id]
            severity = self._severity_for_added_node(entity)
            result.entries.append(
                DiffEntry(
                    kind="node_added",
                    entity_kind=entity.kind.value,
                    entity_id=entity_id,
                    summary=f"Added {entity.kind.value} {entity.name!r}",
                    after=_entity_to_dict(entity),
                    severity=severity,
                )
            )
        for entity_id in sorted(set(base_by_id) - set(head_by_id)):
            entity = base_by_id[entity_id]
            severity = "info"
            if isinstance(entity, Finding) and entity.severity in (
                Severity.CRITICAL,
                Severity.HIGH,
            ):
                # Treat a removed open critical/high finding as an improvement, not a regression.
                severity = "info"
            result.entries.append(
                DiffEntry(
                    kind="node_removed",
                    entity_kind=entity.kind.value,
                    entity_id=entity_id,
                    summary=f"Removed {entity.kind.value} {entity.name!r}",
                    before=_entity_to_dict(entity),
                    severity=severity,
                )
            )
        for entity_id in sorted(set(base_by_id) & set(head_by_id)):
            before = base_by_id[entity_id]
            after = head_by_id[entity_id]
            before_payload = _entity_to_dict(before)
            after_payload = _entity_to_dict(after)
            if before_payload == after_payload:
                continue
            result.entries.append(
                DiffEntry(
                    kind="node_changed",
                    entity_kind=after.kind.value,
                    entity_id=entity_id,
                    summary=f"Changed {after.kind.value}",
                    before=before_payload,
                    after=after_payload,
                    severity="info",
                )
            )

    def _severity_for_added_node(self, entity: Any) -> str:
        if isinstance(entity, Finding) and entity.severity in (Severity.CRITICAL, Severity.HIGH):
            return "regression"
        if isinstance(entity, Vulnerability) and entity.kev_listed:
            return "critical_regression"
        return "info"

    def _diff_edges(self, base: SecurityGraph, head: SecurityGraph, result: DiffResult) -> None:
        base_ids = set(base.relationships)
        head_ids = set(head.relationships)
        for edge_id in sorted(head_ids - base_ids):
            result.entries.append(
                DiffEntry(
                    kind="edge_added",
                    entity_kind=None,
                    entity_id=edge_id,
                    summary=f"Added edge {edge_id}",
                )
            )
        for edge_id in sorted(base_ids - head_ids):
            result.entries.append(
                DiffEntry(
                    kind="edge_removed",
                    entity_kind=None,
                    entity_id=edge_id,
                    summary=f"Removed edge {edge_id}",
                )
            )

    def _diff_scores(self, base: SecurityGraph, head: SecurityGraph, result: DiffResult) -> None:
        base_scores = {s.application_id: s for s in self._scoring.score_applications(base)}
        head_scores = {s.application_id: s for s in self._scoring.score_applications(head)}
        for app_id in sorted(set(base_scores) | set(head_scores)):
            before = base_scores.get(app_id)
            after = head_scores.get(app_id)
            score_before = before.score() if before else 0
            score_after = after.score() if after else 0
            grade_before = before.grade() if before else "-"
            grade_after = after.grade() if after else "-"
            delta = score_after - score_before
            if delta == 0 and grade_before == grade_after and before and after:
                continue
            entry_severity = "info"
            if delta <= -5:
                entry_severity = "regression"
            elif delta < 0:
                entry_severity = "regression" if delta <= -3 else "info"
            name = (
                after.application_name if after else (before.application_name if before else app_id)
            )
            result.score_deltas.append(
                {
                    "application_id": app_id,
                    "application_name": name,
                    "score_before": score_before,
                    "score_after": score_after,
                    "delta": delta,
                    "grade_before": grade_before,
                    "grade_after": grade_after,
                }
            )
            if delta != 0:
                result.entries.append(
                    DiffEntry(
                        kind="score_changed",
                        entity_kind=EntityKind.APPLICATION.value,
                        entity_id=app_id,
                        summary=(
                            f"Score for {name}: {score_before} -> {score_after} ({delta:+d}), "
                            f"grade {grade_before} -> {grade_after}"
                        ),
                        severity=entry_severity,
                    )
                )


def render_diff_table(result: DiffResult) -> str:
    """Return a plain-text table of diff entries for the CLI table renderer."""
    lines = [f"Diff: {result.base_path} -> {result.head_path}"]
    if result.score_deltas:
        lines.append("")
        lines.append("Score deltas:")
        for delta in result.score_deltas:
            lines.append(
                f"  {delta['application_name']:20s} "
                f"{delta['score_before']:>3d} -> {delta['score_after']:>3d} "
                f"({delta['delta']:+d}, {delta['grade_before']} -> {delta['grade_after']})"
            )
    if result.entries:
        lines.append("")
        lines.append(f"Entries ({len(result.entries)}):")
        for entry in result.entries:
            marker = "!" if entry.severity in ("regression", "critical_regression") else " "
            lines.append(f"  {marker} [{entry.kind}] {entry.entity_id}: {entry.summary}")
    if not result.entries and not result.score_deltas:
        lines.append("")
        lines.append("No differences.")
    return "\n".join(lines) + "\n"


def parse_fail_on(value: str) -> FailOn:
    normalized = value.lower()
    if normalized not in {"never", "regressions", "any-change"}:
        raise ValueError(f"--fail-on must be never|regressions|any-change, got {value!r}")
    return normalized  # type: ignore[return-value]


def diff_exit_code(result: DiffResult, fail_on: FailOn) -> int:
    if fail_on == "never":
        return 0
    if fail_on == "any-change":
        return 1 if result.entries else 0
    return 1 if result.has_regressions() else 0


__all__ = [
    "DiffEntry",
    "DiffResult",
    "DiffService",
    "FailOn",
    "diff_exit_code",
    "parse_fail_on",
    "render_diff_table",
]
