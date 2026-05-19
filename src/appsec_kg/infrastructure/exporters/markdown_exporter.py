"""Markdown exporters for posture scores and the full posture report."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from appsec_kg.application.report_service import ReportService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.scoring import ApplicationScore
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph


def render_scores_markdown(scores: list[ApplicationScore]) -> str:
    """Render a posture-score Markdown table with a per-application rule trace."""
    lines = [
        "# Posture Score",
        "",
        "| Application | Criticality | Exposure | Score | Grade |",
        "| --- | --- | --- | --- | --- |",
    ]
    for s in sorted(scores, key=lambda x: (-x.score(), x.application_id)):
        lines.append(
            f"| {s.application_name} | {s.criticality} | {s.exposure} | {s.score()} | {s.grade()} |"
        )
    lines.append("")

    for s in sorted(scores, key=lambda x: (-x.score(), x.application_id)):
        lines.append(f"## {s.application_name} (score {s.score()} / grade {s.grade()})")
        lines.append("")
        lines.append(
            f"Base {s.base} + applied bonus {s.applied_positive()} "
            f"(raw {s.raw_positive()}, cap {s.bonus_cap}) + penalties {s.raw_negative()} "
            f"= **{s.score()}**."
        )
        lines.append("")
        if s.negative_factors:
            lines.append("### Detractors")
            lines.append("")
            lines.append("| Rule | Impact | Entity | Description |")
            lines.append("| --- | --- | --- | --- |")
            for f in sorted(s.negative_factors, key=lambda f: f.impact):
                lines.append(
                    f"| {f.rule_id} | {f.impact} | {f.related_entity_id or ''} | {f.description} |"
                )
            lines.append("")
        if s.positive_factors:
            lines.append("### Positive factors")
            lines.append("")
            lines.append("| Rule | Impact | Entity | Description |")
            lines.append("| --- | --- | --- | --- |")
            for f in s.positive_factors:
                lines.append(
                    f"| {f.rule_id} | +{f.impact} | {f.related_entity_id or ''} | {f.description} |"
                )
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def export_scores_markdown(
    graph: SecurityGraph,
    output_path: Path,
    *,
    scoring_service: ScoringService | None = None,
    now: datetime | None = None,
) -> Path:
    """Render and write the posture-score Markdown to ``output_path``."""
    service = scoring_service or ScoringService(now=now)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        render_scores_markdown(service.score_applications(graph)),
        encoding="utf-8",
    )
    return output_path


def export_report_markdown(
    graph: SecurityGraph,
    output_path: Path,
    *,
    report_service: ReportService | None = None,
    now: datetime | None = None,
) -> Path:
    """Render and write the full posture report (Markdown) to ``output_path``."""
    service = report_service or ReportService(now=now)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(service.render_markdown(graph), encoding="utf-8")
    return output_path
