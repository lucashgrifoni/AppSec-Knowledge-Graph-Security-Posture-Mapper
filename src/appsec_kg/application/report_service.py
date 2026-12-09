"""ReportService: render a human-readable Markdown posture report."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from appsec_kg.application.query_service import QueryResult, QueryService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import Application, Finding
from appsec_kg.domain.enums import EntityKind, FindingStatus, Severity
from appsec_kg.domain.scoring import ApplicationScore, finding_is_open_risk
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph


class ReportService:
    """Assembles the Markdown report out of query + score results."""

    def __init__(
        self,
        *,
        query_service: QueryService | None = None,
        scoring_service: ScoringService | None = None,
        now: datetime | None = None,
    ) -> None:
        self._query_service = query_service or QueryService()
        self._scoring_service = scoring_service or ScoringService(now=now)
        self._now = (now or datetime.now(UTC)).astimezone(UTC)

    def render_markdown(self, graph: SecurityGraph) -> str:
        scores = self._scoring_service.score_applications(graph)
        queries = {qr.definition.name: qr for qr in self._query_service.run_all(graph)}
        sections: list[str] = []
        sections.append(self._heading(graph, scores))
        sections.append(self._executive_summary(graph, scores, queries))
        sections.append(self._top_risks(graph, queries))
        sections.append(self._scores_section(scores))
        sections.append(self._findings_section(graph))
        sections.append(self._ownership_section(queries["repositories-without-owner"]))
        sections.append(self._release_readiness_section(queries["release-readiness-gaps"]))
        sections.append(self._control_coverage_section(queries["control-coverage"]))
        sections.append(self._appendix(queries))
        return "\n\n".join(sections).rstrip() + "\n"

    # ------------------------------------------------------------------
    # Sections
    # ------------------------------------------------------------------

    def _heading(self, graph: SecurityGraph, scores: list[ApplicationScore]) -> str:
        generated = self._now.isoformat().replace("+00:00", "Z")
        app_count = len(graph.nodes_by_kind(EntityKind.APPLICATION))
        avg = round(sum(s.score() for s in scores) / len(scores), 1) if scores else 0.0
        return (
            "# Security Posture Report\n"
            f"_Generated {generated}_\n\n"
            f"- Applications: **{app_count}**\n"
            f"- Average posture score: **{avg}**\n"
        )

    def _executive_summary(
        self,
        graph: SecurityGraph,
        scores: list[ApplicationScore],
        queries: dict[str, QueryResult],
    ) -> str:
        open_critical = len(self._open_critical_findings(graph))
        crit_dep_rows = queries["internet-facing-critical-dependencies"].rows
        release_gap_rows = queries["release-readiness-gaps"].rows
        owner_gap_rows = queries["repositories-without-owner"].rows
        expired_rows = queries["expired-exceptions"].rows
        no_tm_rows = queries["apps-without-threat-model"].rows
        failing = [s for s in scores if s.grade() in {"D", "F"}]

        lines = ["## Executive summary", ""]
        lines.append(f"- **Open critical findings**: {open_critical}")
        lines.append(f"- **Internet-facing critical dependency exposures**: {len(crit_dep_rows)}")
        lines.append(f"- **Releases with evidence gaps**: {len(release_gap_rows)}")
        lines.append(f"- **Repositories without owner**: {len(owner_gap_rows)}")
        lines.append(f"- **Applications without threat model**: {len(no_tm_rows)}")
        lines.append(f"- **Expired exceptions still on record**: {len(expired_rows)}")
        lines.append(f"- **Applications at grade D/F**: {len(failing)}")
        return "\n".join(lines)

    def _top_risks(self, graph: SecurityGraph, queries: dict[str, QueryResult]) -> str:
        lines = ["## Top risks", ""]
        crit_findings = self._open_critical_findings(graph)
        if crit_findings:
            lines.append("### Critical findings (unresolved)")
            lines.append("")
            lines.append("| Finding | Tool | Repository | Application |")
            lines.append("| --- | --- | --- | --- |")
            for f in sorted(crit_findings, key=lambda x: x.id):
                lines.append(
                    f"| {f.name} | {f.tool} | {f.repository_id or ''} | {f.application_id or ''} |"
                )
            lines.append("")

        dep_rows = queries["internet-facing-critical-dependencies"].rows
        if dep_rows:
            lines.append("### Critical dependencies on internet-facing apps")
            lines.append("")
            lines.append("| Application | Dependency | Version | Vulnerability |")
            lines.append("| --- | --- | --- | --- |")
            for row in dep_rows:
                lines.append(
                    f"| {row['application_name']} | {row['package']} | "
                    f"{row['version']} | {row['cve'] or row['vulnerability_id']} |"
                )
            lines.append("")
        return "\n".join(lines).rstrip()

    def _open_critical_findings(self, graph: SecurityGraph) -> list[Finding]:
        """Critical findings still open risk, by the status test the score and queries use."""
        found: list[Finding] = []
        for f in graph.nodes_by_kind(EntityKind.FINDING):
            if not isinstance(f, Finding) or f.severity is not Severity.CRITICAL:
                continue
            excepted = f.finding_status is FindingStatus.ACCEPTED_RISK and (
                self._scoring_service.has_active_exception(graph, f.id)
            )
            if finding_is_open_risk(f.finding_status, excepted=excepted):
                found.append(f)
        return found

    def _scores_section(self, scores: list[ApplicationScore]) -> str:
        lines = ["## Score per application", ""]
        lines.append("| Application | Criticality | Exposure | Score | Grade |")
        lines.append("| --- | --- | --- | --- | --- |")
        for s in sorted(scores, key=lambda s: (-s.score(), s.application_id)):
            lines.append(
                f"| {s.application_name} | {s.criticality} | {s.exposure} | "
                f"{s.score()} | {s.grade()} |"
            )
        lines.append("")

        for s in sorted(scores, key=lambda s: (-s.score(), s.application_id)):
            lines.append(f"### {s.application_name} (score {s.score()} / grade {s.grade()})")
            lines.append("")
            lines.append(
                f"Base {s.base} + bonuses {s.applied_positive()} "
                f"(raw {s.raw_positive()}, cap {s.bonus_cap}) + penalties {s.raw_negative()} "
                f"= **{s.score()}**."
            )
            lines.append("")
            if s.negative_factors:
                lines.append("**Top detractors**")
                lines.append("")
                lines.append("| Rule | Impact | Entity | Description |")
                lines.append("| --- | --- | --- | --- |")
                for f in sorted(s.negative_factors, key=lambda f: f.impact)[:10]:
                    lines.append(
                        f"| {f.rule_id} | {f.impact} | {f.related_entity_id or ''} | "
                        f"{f.description} |"
                    )
                lines.append("")
            if s.positive_factors:
                lines.append("**Positive factors**")
                lines.append("")
                lines.append("| Rule | Impact | Entity | Description |")
                lines.append("| --- | --- | --- | --- |")
                for f in s.positive_factors:
                    lines.append(
                        f"| {f.rule_id} | +{f.impact} | {f.related_entity_id or ''} | "
                        f"{f.description} |"
                    )
                lines.append("")
        return "\n".join(lines).rstrip()

    def _findings_section(self, graph: SecurityGraph) -> str:
        findings = [f for f in graph.nodes_by_kind(EntityKind.FINDING) if isinstance(f, Finding)]
        by_app: dict[str, list[Finding]] = {}
        for f in findings:
            by_app.setdefault(f.application_id or "unassigned", []).append(f)

        apps = graph.nodes_by_kind(EntityKind.APPLICATION)
        name_of = {a.id: a.name for a in apps if isinstance(a, Application)}

        lines = ["## Findings by application", ""]
        for app_id in sorted(by_app):
            app_findings = sorted(by_app[app_id], key=lambda f: f.id)
            display = name_of.get(app_id, app_id)
            lines.append(f"### {display}")
            lines.append("")
            lines.append("| Severity | Status | Rule | Tool | Location |")
            lines.append("| --- | --- | --- | --- | --- |")
            for f in app_findings:
                lines.append(
                    f"| {f.severity.value} | {f.finding_status.value} | {f.rule_id or ''} | "
                    f"{f.tool} | {f.location or ''} |"
                )
            lines.append("")
        return "\n".join(lines).rstrip()

    def _ownership_section(self, result: QueryResult) -> str:
        if not result.rows:
            return "## Ownership gaps\n\n_All repositories have a resolvable owner._"
        lines = ["## Ownership gaps", ""]
        lines.append(result.to_markdown().split("\n", 1)[1].strip())
        return "\n".join(lines)

    def _release_readiness_section(self, result: QueryResult) -> str:
        if not result.rows:
            return "## Release readiness\n\n_All releases meet evidence requirements._"
        lines = ["## Release readiness", ""]
        lines.append(result.to_markdown().split("\n", 1)[1].strip())
        return "\n".join(lines)

    def _control_coverage_section(self, result: QueryResult) -> str:
        lines = ["## Control coverage", ""]
        lines.append(result.to_markdown().split("\n", 1)[1].strip())
        return "\n".join(lines)

    def _appendix(self, queries: dict[str, QueryResult]) -> str:
        """Provenance references so auditors can follow every claim back to a file."""
        lines = [
            "## Appendix - data sources",
            "",
            "All data in this report comes from the ingested workspace, with the provenance stored on every node and edge (see `graph.json`).",
            "",
            "Queries evaluated for this report:",
            "",
        ]
        for name, result in sorted(queries.items()):
            lines.append(
                f"- `{name}` - {len(result.rows)} rows, severity={result.definition.severity.value}"
            )
        return "\n".join(lines)


def simple_dump(obj: Any) -> str:
    """Small helper for future callers who want to dump arbitrary objects; unused today."""
    import json

    return json.dumps(obj, indent=2, ensure_ascii=False, default=str)
