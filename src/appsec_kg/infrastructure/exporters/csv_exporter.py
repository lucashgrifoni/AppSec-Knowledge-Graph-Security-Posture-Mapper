"""CSV exporter: flatten the graph + queries + scores into spreadsheet files."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

from appsec_kg.application.query_service import QueryService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import (
    Application,
    Dependency,
    Finding,
    Repository,
    Vulnerability,
)
from appsec_kg.domain.enums import EntityKind
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph


def _write_csv(path: Path, columns: list[str], rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({col: _fmt(row.get(col)) for col in columns})


def _fmt(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, list):
        return ",".join(str(x) for x in value)
    return str(value)


def export_csv_bundle(
    graph: SecurityGraph, output_dir: Path, *, scoring: ScoringService | None = None
) -> list[Path]:
    """Produce every CSV export under ``output_dir``. Returns the list of paths."""
    paths: list[Path] = []
    output_dir.mkdir(parents=True, exist_ok=True)

    # applications
    apps_rows = []
    for entity in graph.nodes_by_kind(EntityKind.APPLICATION):
        if isinstance(entity, Application):
            apps_rows.append(
                {
                    "application_id": entity.id,
                    "application_name": entity.name,
                    "criticality": entity.criticality.value,
                    "exposure": entity.exposure.value,
                    "owner_id": entity.owner_id or "",
                    "business_unit": entity.business_unit or "",
                    "environments": [e.value for e in entity.environments],
                }
            )
    apps_path = output_dir / "applications.csv"
    _write_csv(
        apps_path,
        [
            "application_id",
            "application_name",
            "criticality",
            "exposure",
            "owner_id",
            "business_unit",
            "environments",
        ],
        apps_rows,
    )
    paths.append(apps_path)

    # repositories
    repo_rows = []
    for entity in graph.nodes_by_kind(EntityKind.REPOSITORY):
        if isinstance(entity, Repository):
            repo_rows.append(
                {
                    "repository_id": entity.id,
                    "repository_name": entity.name,
                    "owner_id": entity.owner_id or "",
                    "application_id": entity.application_id or "",
                    "url": entity.url or "",
                    "default_branch": entity.default_branch,
                }
            )
    repos_path = output_dir / "repositories.csv"
    _write_csv(
        repos_path,
        [
            "repository_id",
            "repository_name",
            "owner_id",
            "application_id",
            "url",
            "default_branch",
        ],
        repo_rows,
    )
    paths.append(repos_path)

    # findings
    finding_rows = []
    for entity in graph.nodes_by_kind(EntityKind.FINDING):
        if isinstance(entity, Finding):
            finding_rows.append(
                {
                    "finding_id": entity.id,
                    "name": entity.name,
                    "severity": entity.severity.value,
                    "status": entity.finding_status.value,
                    "tool": entity.tool,
                    "rule_id": entity.rule_id or "",
                    "repository_id": entity.repository_id or "",
                    "application_id": entity.application_id or "",
                    "location": entity.location or "",
                }
            )
    findings_path = output_dir / "findings.csv"
    _write_csv(
        findings_path,
        [
            "finding_id",
            "name",
            "severity",
            "status",
            "tool",
            "rule_id",
            "repository_id",
            "application_id",
            "location",
        ],
        finding_rows,
    )
    paths.append(findings_path)

    # dependencies
    dep_rows = []
    for entity in graph.nodes_by_kind(EntityKind.DEPENDENCY):
        if isinstance(entity, Dependency):
            dep_rows.append(
                {
                    "dependency_id": entity.id,
                    "package_name": entity.package_name,
                    "version": entity.version,
                    "ecosystem": entity.ecosystem,
                    "purl": entity.purl or "",
                    "direct": entity.direct,
                }
            )
    deps_path = output_dir / "dependencies.csv"
    _write_csv(
        deps_path,
        ["dependency_id", "package_name", "version", "ecosystem", "purl", "direct"],
        dep_rows,
    )
    paths.append(deps_path)

    # vulnerabilities
    vuln_rows = []
    for entity in graph.nodes_by_kind(EntityKind.VULNERABILITY):
        if isinstance(entity, Vulnerability):
            vuln_rows.append(
                {
                    "vulnerability_id": entity.id,
                    "cve_id": entity.cve_id or "",
                    "ghsa_id": entity.ghsa_id or "",
                    "severity": entity.severity.value,
                    "cwe_ids": entity.cwe_ids,
                    "summary": (entity.summary or "").replace("\n", " ")[:500],
                }
            )
    vulns_path = output_dir / "vulnerabilities.csv"
    _write_csv(
        vulns_path,
        ["vulnerability_id", "cve_id", "ghsa_id", "severity", "cwe_ids", "summary"],
        vuln_rows,
    )
    paths.append(vulns_path)

    # scores
    score_rows = []
    for score in (scoring or ScoringService()).score_applications(graph):
        score_rows.append(
            {
                "application_id": score.application_id,
                "application_name": score.application_name,
                "criticality": score.criticality,
                "exposure": score.exposure,
                "score": score.score(),
                "grade": score.grade(),
                "positive_applied": score.applied_positive(),
                "positive_raw": score.raw_positive(),
                "bonus_cap": score.bonus_cap,
                "negative": score.raw_negative(),
            }
        )
    scores_path = output_dir / "scores.csv"
    _write_csv(
        scores_path,
        [
            "application_id",
            "application_name",
            "criticality",
            "exposure",
            "score",
            "grade",
            "positive_applied",
            "positive_raw",
            "bonus_cap",
            "negative",
        ],
        score_rows,
    )
    paths.append(scores_path)

    # per-query CSVs
    queries_dir = output_dir / "queries"
    queries_dir.mkdir(parents=True, exist_ok=True)
    for result in QueryService().run_all(graph):
        query_path = queries_dir / f"{result.definition.name}.csv"
        _write_csv(query_path, result.definition.columns, result.rows)
        paths.append(query_path)
    return paths
