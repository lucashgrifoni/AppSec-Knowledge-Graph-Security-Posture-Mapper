"""Catalog of pre-packaged AppSec queries over the knowledge graph."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from appsec_kg.domain.entities import (
    Application,
    Control,
    Dependency,
    ExceptionRecord,
    Finding,
    Pipeline,
    Release,
    Repository,
    ThreatModel,
    VexStatement,
    Vulnerability,
)
from appsec_kg.domain.enums import (
    Criticality,
    EntityKind,
    ExceptionStatus,
    ExposureType,
    FindingStatus,
    RelationshipType,
    Severity,
    VexState,
)
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

QueryRow = dict[str, Any]
QueryRunner = Callable[[SecurityGraph], list[QueryRow]]


@dataclass(frozen=True)
class QueryDefinition:
    name: str
    description: str
    columns: list[str]
    severity: Severity
    runner: QueryRunner


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _entities(graph: SecurityGraph, kind: EntityKind) -> list[Any]:
    return graph.nodes_by_kind(kind)


def _app_of_repo(graph: SecurityGraph, repo: Repository) -> Application | None:
    if not repo.application_id:
        return None
    entity = graph.entity(repo.application_id)
    return entity if isinstance(entity, Application) else None


def _apps_of_repo_or_dep(graph: SecurityGraph, target_id: str) -> set[str]:
    """Set of application ids that reach ``target_id`` via repo or artifact."""
    app_ids: set[str] = set()
    # repos pointing to this dep
    for edge in graph.incoming(target_id, RelationshipType.REPO_HAS_DEPENDENCY):
        repo = graph.entity(edge.source_id)
        if isinstance(repo, Repository) and repo.application_id:
            app_ids.add(repo.application_id)
    return app_ids


def _active_exception_for_finding(graph: SecurityGraph, finding_id: str) -> ExceptionRecord | None:
    now = datetime.now(UTC)
    for edge in graph.incoming(finding_id, RelationshipType.EXCEPTION_COVERS_FINDING):
        exc = graph.entity(edge.source_id)
        if (
            isinstance(exc, ExceptionRecord)
            and exc.exception_status is ExceptionStatus.ACTIVE
            and (exc.expires_at is None or exc.expires_at > now)
        ):
            return exc
    return None


# ---------------------------------------------------------------------------
# Query runners
# ---------------------------------------------------------------------------


def _q_repositories_without_owner(graph: SecurityGraph) -> list[QueryRow]:
    owner_ids = {o.id for o in _entities(graph, EntityKind.OWNER)}
    rows: list[QueryRow] = []
    for repo in _entities(graph, EntityKind.REPOSITORY):
        assert isinstance(repo, Repository)
        issue: str | None = None
        if not repo.owner_id:
            issue = "no owner_id declared"
        elif repo.owner_id not in owner_ids:
            issue = f"owner_id {repo.owner_id!r} does not resolve"
        if issue:
            rows.append(
                {
                    "repository_id": repo.id,
                    "repository_name": repo.name,
                    "application_id": repo.application_id or "",
                    "issue": issue,
                }
            )
    rows.sort(key=lambda r: r["repository_id"])
    return rows


def _q_internet_facing_critical_dependencies(graph: SecurityGraph) -> list[QueryRow]:
    rows: list[QueryRow] = []
    for app in _entities(graph, EntityKind.APPLICATION):
        assert isinstance(app, Application)
        if app.exposure is not ExposureType.INTERNET_FACING:
            continue
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            repo = graph.entity(repo_edge.target_id)
            if not isinstance(repo, Repository):
                continue
            for dep_edge in graph.outgoing(repo.id, RelationshipType.REPO_HAS_DEPENDENCY):
                dep = graph.entity(dep_edge.target_id)
                if not isinstance(dep, Dependency):
                    continue
                for vuln_edge in graph.outgoing(
                    dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY
                ):
                    vuln = graph.entity(vuln_edge.target_id)
                    if not isinstance(vuln, Vulnerability):
                        continue
                    if vuln.severity is Severity.CRITICAL:
                        rows.append(
                            {
                                "application_id": app.id,
                                "application_name": app.name,
                                "repository_id": repo.id,
                                "dependency_id": dep.id,
                                "package": dep.package_name,
                                "version": dep.version,
                                "vulnerability_id": vuln.id,
                                "cve": vuln.cve_id or vuln.ghsa_id or "",
                            }
                        )
    rows.sort(key=lambda r: (r["application_id"], r["dependency_id"], r["vulnerability_id"]))
    return rows


def _q_pipelines_without_sbom(graph: SecurityGraph) -> list[QueryRow]:
    rows: list[QueryRow] = []
    for pipeline in _entities(graph, EntityKind.PIPELINE):
        assert isinstance(pipeline, Pipeline)
        if pipeline.has_sbom:
            continue
        repo = graph.entity(pipeline.repository_id)
        app_id = ""
        if isinstance(repo, Repository) and repo.application_id:
            app_id = repo.application_id
        rows.append(
            {
                "pipeline_id": pipeline.id,
                "pipeline_name": pipeline.name,
                "repository_id": pipeline.repository_id,
                "application_id": app_id,
                "platform": pipeline.platform,
            }
        )
    rows.sort(key=lambda r: r["pipeline_id"])
    return rows


def _q_critical_findings_without_control(graph: SecurityGraph) -> list[QueryRow]:
    rows: list[QueryRow] = []
    for finding in _entities(graph, EntityKind.FINDING):
        assert isinstance(finding, Finding)
        if finding.severity is not Severity.CRITICAL:
            continue
        if finding.finding_status is FindingStatus.RESOLVED:
            continue
        if _active_exception_for_finding(graph, finding.id) is not None:
            continue
        rows.append(
            {
                "finding_id": finding.id,
                "name": finding.name,
                "severity": finding.severity.value,
                "status": finding.finding_status.value,
                "repository_id": finding.repository_id or "",
                "application_id": finding.application_id or "",
                "tool": finding.tool,
            }
        )
    rows.sort(key=lambda r: r["finding_id"])
    return rows


_TM_REQUIRED_CRITICALITIES = {Criticality.HIGH, Criticality.TIER_ZERO}


def _q_apps_without_threat_model(graph: SecurityGraph) -> list[QueryRow]:
    apps_with_tm: set[str] = set()
    for tm in _entities(graph, EntityKind.THREAT_MODEL):
        assert isinstance(tm, ThreatModel)
        apps_with_tm.add(tm.application_id)
    rows: list[QueryRow] = []
    for app in _entities(graph, EntityKind.APPLICATION):
        assert isinstance(app, Application)
        if app.id in apps_with_tm:
            continue
        required = app.criticality in _TM_REQUIRED_CRITICALITIES
        rows.append(
            {
                "application_id": app.id,
                "application_name": app.name,
                "criticality": app.criticality.value,
                "exposure": app.exposure.value,
                "threat_model_required": required,
            }
        )
    rows.sort(key=lambda r: (not r["threat_model_required"], r["application_id"]))
    return rows


def _q_shared_vulnerable_dependencies(graph: SecurityGraph) -> list[QueryRow]:
    rows: list[QueryRow] = []
    for dep in _entities(graph, EntityKind.DEPENDENCY):
        assert isinstance(dep, Dependency)
        vuln_ids = [
            edge.target_id
            for edge in graph.outgoing(dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY)
        ]
        if not vuln_ids:
            continue
        app_ids = _apps_of_repo_or_dep(graph, dep.id)
        if len(app_ids) < 2:
            continue
        vuln_severities = []
        for vuln_id in vuln_ids:
            vuln = graph.entity(vuln_id)
            if isinstance(vuln, Vulnerability):
                vuln_severities.append(vuln.severity.value)
        rows.append(
            {
                "dependency_id": dep.id,
                "package": dep.package_name,
                "version": dep.version,
                "vulnerabilities": ",".join(sorted(set(vuln_ids))),
                "max_severity": _max_severity(vuln_severities),
                "applications": ",".join(sorted(app_ids)),
                "application_count": len(app_ids),
            }
        )
    rows.sort(key=lambda r: (-r["application_count"], r["dependency_id"]))
    return rows


def _max_severity(severities: list[str]) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    best = -1
    for sev in severities:
        if sev in order:
            best = max(best, order.index(sev))
    return order[best] if best >= 0 else ""


def _q_expired_exceptions(graph: SecurityGraph) -> list[QueryRow]:
    now = datetime.now(UTC)
    rows: list[QueryRow] = []
    for exc in _entities(graph, EntityKind.EXCEPTION):
        assert isinstance(exc, ExceptionRecord)
        expired_by_status = exc.exception_status is ExceptionStatus.EXPIRED
        expired_by_date = exc.expires_at is not None and exc.expires_at <= now
        if not (expired_by_status or expired_by_date):
            continue
        rows.append(
            {
                "exception_id": exc.id,
                "name": exc.name,
                "status": exc.exception_status.value,
                "expires_at": exc.expires_at.isoformat().replace("+00:00", "Z")
                if exc.expires_at
                else "",
                "approver": exc.approver or "",
                "finding_ids": ",".join(exc.finding_ids),
                "control_ids": ",".join(exc.control_ids),
            }
        )
    rows.sort(key=lambda r: r["exception_id"])
    return rows


def _required_control_families(criticality: Criticality) -> list[str]:
    if criticality in (Criticality.HIGH, Criticality.TIER_ZERO):
        return ["SAST", "SCA", "Secrets", "ThreatModel"]
    if criticality is Criticality.MEDIUM:
        return ["SAST", "SCA"]
    return ["SAST"]


def _q_control_coverage(graph: SecurityGraph) -> list[QueryRow]:
    rows: list[QueryRow] = []
    for app in _entities(graph, EntityKind.APPLICATION):
        assert isinstance(app, Application)
        covering_families: set[str] = set()
        for edge in graph.incoming(app.id, RelationshipType.CONTROL_COVERS_APP):
            control = graph.entity(edge.source_id)
            if isinstance(control, Control) and control.enforced:
                covering_families.add(control.control_family)
        required = _required_control_families(app.criticality)
        missing = [fam for fam in required if fam not in covering_families]
        coverage = (len(required) - len(missing)) / len(required) if required else 1.0
        rows.append(
            {
                "application_id": app.id,
                "application_name": app.name,
                "criticality": app.criticality.value,
                "required": ",".join(required),
                "covered": ",".join(sorted(covering_families)),
                "missing": ",".join(missing),
                "coverage_pct": round(coverage * 100, 1),
            }
        )
    rows.sort(key=lambda r: (r["coverage_pct"], r["application_id"]))
    return rows


def _q_posture_by_application(graph: SecurityGraph) -> list[QueryRow]:
    rows: list[QueryRow] = []
    for app in _entities(graph, EntityKind.APPLICATION):
        assert isinstance(app, Application)
        critical_findings = 0
        open_findings = 0
        for edge in graph.outgoing(app.id, RelationshipType.APP_HAS_FINDING):
            finding = graph.entity(edge.target_id)
            if not isinstance(finding, Finding):
                continue
            if finding.finding_status is FindingStatus.RESOLVED:
                continue
            open_findings += 1
            if finding.severity is Severity.CRITICAL:
                critical_findings += 1

        vulnerable_deps = 0
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for dep_edge in graph.outgoing(
                repo_edge.target_id, RelationshipType.REPO_HAS_DEPENDENCY
            ):
                if any(
                    True
                    for _ in graph.outgoing(
                        dep_edge.target_id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY
                    )
                ):
                    vulnerable_deps += 1

        has_tm = any(True for _ in graph.outgoing(app.id, RelationshipType.APP_HAS_THREAT_MODEL))
        has_sbom_pipeline = False
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for pl_edge in graph.outgoing(repo_edge.target_id, RelationshipType.REPO_HAS_PIPELINE):
                pipeline = graph.entity(pl_edge.target_id)
                if isinstance(pipeline, Pipeline) and pipeline.has_sbom:
                    has_sbom_pipeline = True
        rows.append(
            {
                "application_id": app.id,
                "application_name": app.name,
                "criticality": app.criticality.value,
                "exposure": app.exposure.value,
                "open_findings": open_findings,
                "critical_findings": critical_findings,
                "vulnerable_deps": vulnerable_deps,
                "has_threat_model": has_tm,
                "has_sbom_pipeline": has_sbom_pipeline,
            }
        )
    rows.sort(key=lambda r: (-r["critical_findings"], -r["open_findings"], r["application_id"]))
    return rows


def _required_evidence_for_release(criticality: Criticality) -> list[str]:
    if criticality in (Criticality.HIGH, Criticality.TIER_ZERO):
        return ["sbom", "sast-report", "threat-model"]
    if criticality is Criticality.MEDIUM:
        return ["sbom", "sast-report"]
    return ["sast-report"]


def _q_release_readiness_gaps(graph: SecurityGraph) -> list[QueryRow]:
    rows: list[QueryRow] = []
    for release in _entities(graph, EntityKind.RELEASE):
        assert isinstance(release, Release)
        app = graph.entity(release.application_id)
        criticality = app.criticality if isinstance(app, Application) else Criticality.MEDIUM
        required = _required_evidence_for_release(criticality)
        provided_types: set[str] = set()
        for edge in graph.outgoing(release.id, RelationshipType.RELEASE_HAS_EVIDENCE):
            evidence = graph.entity(edge.target_id)
            if evidence is not None:
                provided_types.add(getattr(evidence, "evidence_type", ""))
        missing = [etype for etype in required if etype not in provided_types]
        if not missing:
            continue
        rows.append(
            {
                "release_id": release.id,
                "application_id": release.application_id,
                "version": release.version,
                "criticality": criticality.value,
                "required_evidence": ",".join(required),
                "missing_evidence": ",".join(missing),
            }
        )
    rows.sort(key=lambda r: r["release_id"])
    return rows


def _q_vex_suppressed_vulnerabilities(graph: SecurityGraph) -> list[QueryRow]:
    """All vulnerabilities currently suppressed by a `not_affected` or `fixed` VEX statement."""
    rows: list[QueryRow] = []
    for vex in _entities(graph, EntityKind.VEX):
        if not isinstance(vex, VexStatement):
            continue
        if vex.state not in (VexState.NOT_AFFECTED, VexState.FIXED):
            continue
        for edge in graph.outgoing(vex.id, RelationshipType.VEX_AFFECTS_VULNERABILITY):
            vuln = graph.entity(edge.target_id)
            if not isinstance(vuln, Vulnerability):
                continue
            rows.append(
                {
                    "vulnerability_id": vuln.id,
                    "cve": vuln.cve_id or "",
                    "ghsa": vuln.ghsa_id or "",
                    "vex_id": vex.id,
                    "state": vex.state.value,
                    "justification": vex.justification.value if vex.justification else "",
                    "issuer": vex.issuer,
                    "issued_at": vex.issued_at.date().isoformat(),
                    "format": vex.statement_format,
                }
            )
    rows.sort(key=lambda r: (r["issuer"], r["vulnerability_id"]))
    return rows


def _q_kev_exposed_applications(graph: SecurityGraph) -> list[QueryRow]:
    """Applications carrying dependencies that are tagged as CISA KEV-listed."""
    rows: list[QueryRow] = []
    for app in _entities(graph, EntityKind.APPLICATION):
        if not isinstance(app, Application):
            continue
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            repo = graph.entity(repo_edge.target_id)
            if not isinstance(repo, Repository):
                continue
            for dep_edge in graph.outgoing(repo.id, RelationshipType.REPO_HAS_DEPENDENCY):
                dep = graph.entity(dep_edge.target_id)
                if not isinstance(dep, Dependency):
                    continue
                for vuln_edge in graph.outgoing(
                    dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY
                ):
                    vuln = graph.entity(vuln_edge.target_id)
                    if not isinstance(vuln, Vulnerability) or not vuln.kev_listed:
                        continue
                    rows.append(
                        {
                            "application_id": app.id,
                            "application_name": app.name,
                            "exposure": app.exposure.value,
                            "dependency_id": dep.id,
                            "package": dep.package_name,
                            "version": dep.version,
                            "cve": vuln.cve_id or "",
                            "vulnerability_id": vuln.id,
                            "kev_added_at": (
                                vuln.kev_added_at.date().isoformat() if vuln.kev_added_at else ""
                            ),
                            "ransomware_use": (
                                "yes"
                                if vuln.kev_ransomware_use is True
                                else "no"
                                if vuln.kev_ransomware_use is False
                                else ""
                            ),
                        }
                    )
    rows.sort(
        key=lambda r: (
            0 if r["exposure"] == "internet-facing" else 1,
            r["kev_added_at"] or "9999-99-99",
            r["application_id"],
            r["dependency_id"],
        ),
    )
    return rows


def _q_epss_prioritized_findings(graph: SecurityGraph) -> list[QueryRow]:
    """Vulnerable dependencies ranked by EPSS exploit probability.

    Surfaces only entries where ``vuln.epss_score`` is populated; if the
    workspace was ingested without ``--epss-feed``, the result is empty.
    """
    rows: list[QueryRow] = []
    for dep in _entities(graph, EntityKind.DEPENDENCY):
        if not isinstance(dep, Dependency):
            continue
        for edge in graph.outgoing(dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY):
            vuln = graph.entity(edge.target_id)
            if not isinstance(vuln, Vulnerability) or vuln.epss_score is None:
                continue
            if vuln.epss_score < 0.5:
                continue
            for app_id in _apps_of_repo_or_dep(graph, dep.id):
                app = graph.entity(app_id)
                if not isinstance(app, Application):
                    continue
                rows.append(
                    {
                        "application_id": app.id,
                        "application_name": app.name,
                        "dependency_id": dep.id,
                        "package": dep.package_name,
                        "version": dep.version,
                        "cve": vuln.cve_id or "",
                        "vulnerability_id": vuln.id,
                        "epss_score": round(vuln.epss_score, 4),
                        "epss_percentile": (
                            round(vuln.epss_percentile, 4)
                            if vuln.epss_percentile is not None
                            else None
                        ),
                        "severity": vuln.severity.value,
                    }
                )
    rows.sort(
        key=lambda r: (
            -(r["epss_score"] or 0.0),
            r["severity"],
            r["application_id"],
            r["dependency_id"],
        ),
    )
    return rows


# ---------------------------------------------------------------------------
# Catalog registration
# ---------------------------------------------------------------------------

QUERY_CATALOG: dict[str, QueryDefinition] = {
    "repositories-without-owner": QueryDefinition(
        name="repositories-without-owner",
        description="Repositories with no declared owner or with an unresolved owner reference.",
        columns=["repository_id", "repository_name", "application_id", "issue"],
        severity=Severity.MEDIUM,
        runner=_q_repositories_without_owner,
    ),
    "internet-facing-critical-dependencies": QueryDefinition(
        name="internet-facing-critical-dependencies",
        description="Internet-facing applications whose dependencies carry critical vulnerabilities.",
        columns=[
            "application_id",
            "application_name",
            "repository_id",
            "dependency_id",
            "package",
            "version",
            "vulnerability_id",
            "cve",
        ],
        severity=Severity.CRITICAL,
        runner=_q_internet_facing_critical_dependencies,
    ),
    "pipelines-without-sbom": QueryDefinition(
        name="pipelines-without-sbom",
        description="Pipelines shipping code without producing an SBOM.",
        columns=["pipeline_id", "pipeline_name", "repository_id", "application_id", "platform"],
        severity=Severity.HIGH,
        runner=_q_pipelines_without_sbom,
    ),
    "critical-findings-without-control": QueryDefinition(
        name="critical-findings-without-control",
        description="Open, critical findings that are not covered by an active exception.",
        columns=[
            "finding_id",
            "name",
            "severity",
            "status",
            "repository_id",
            "application_id",
            "tool",
        ],
        severity=Severity.CRITICAL,
        runner=_q_critical_findings_without_control,
    ),
    "apps-without-threat-model": QueryDefinition(
        name="apps-without-threat-model",
        description="Applications that have no threat model attached (flagged for high/tier_zero).",
        columns=[
            "application_id",
            "application_name",
            "criticality",
            "exposure",
            "threat_model_required",
        ],
        severity=Severity.HIGH,
        runner=_q_apps_without_threat_model,
    ),
    "shared-vulnerable-dependencies": QueryDefinition(
        name="shared-vulnerable-dependencies",
        description="Vulnerable dependencies that are reused across multiple applications.",
        columns=[
            "dependency_id",
            "package",
            "version",
            "vulnerabilities",
            "max_severity",
            "applications",
            "application_count",
        ],
        severity=Severity.HIGH,
        runner=_q_shared_vulnerable_dependencies,
    ),
    "expired-exceptions": QueryDefinition(
        name="expired-exceptions",
        description="Security exceptions that have expired or been marked expired.",
        columns=[
            "exception_id",
            "name",
            "status",
            "expires_at",
            "approver",
            "finding_ids",
            "control_ids",
        ],
        severity=Severity.MEDIUM,
        runner=_q_expired_exceptions,
    ),
    "control-coverage": QueryDefinition(
        name="control-coverage",
        description="Per-application view of required vs covered control families.",
        columns=[
            "application_id",
            "application_name",
            "criticality",
            "required",
            "covered",
            "missing",
            "coverage_pct",
        ],
        severity=Severity.MEDIUM,
        runner=_q_control_coverage,
    ),
    "posture-by-application": QueryDefinition(
        name="posture-by-application",
        description="Headline posture signals per application (findings, vulns, TM, SBOM).",
        columns=[
            "application_id",
            "application_name",
            "criticality",
            "exposure",
            "open_findings",
            "critical_findings",
            "vulnerable_deps",
            "has_threat_model",
            "has_sbom_pipeline",
        ],
        severity=Severity.INFO,
        runner=_q_posture_by_application,
    ),
    "release-readiness-gaps": QueryDefinition(
        name="release-readiness-gaps",
        description="Releases that are missing evidence required for their application's criticality.",
        columns=[
            "release_id",
            "application_id",
            "version",
            "criticality",
            "required_evidence",
            "missing_evidence",
        ],
        severity=Severity.HIGH,
        runner=_q_release_readiness_gaps,
    ),
    "vex-suppressed-vulnerabilities": QueryDefinition(
        name="vex-suppressed-vulnerabilities",
        description=(
            "Vulnerabilities currently suppressed by a `not_affected` or `fixed` VEX statement."
        ),
        columns=[
            "vulnerability_id",
            "cve",
            "ghsa",
            "vex_id",
            "state",
            "justification",
            "issuer",
            "issued_at",
            "format",
        ],
        severity=Severity.MEDIUM,
        runner=_q_vex_suppressed_vulnerabilities,
    ),
    "kev-exposed-applications": QueryDefinition(
        name="kev-exposed-applications",
        description=(
            "Applications carrying CISA KEV-listed CVEs (requires `--kev-feed` at ingest)."
        ),
        columns=[
            "application_id",
            "application_name",
            "exposure",
            "dependency_id",
            "package",
            "version",
            "cve",
            "vulnerability_id",
            "kev_added_at",
            "ransomware_use",
        ],
        severity=Severity.CRITICAL,
        runner=_q_kev_exposed_applications,
    ),
    "epss-prioritized-findings": QueryDefinition(
        name="epss-prioritized-findings",
        description=(
            "Vulnerable dependencies ranked by EPSS exploit probability "
            "(requires `--epss-feed` at ingest time)."
        ),
        columns=[
            "application_id",
            "application_name",
            "dependency_id",
            "package",
            "version",
            "cve",
            "vulnerability_id",
            "epss_score",
            "epss_percentile",
            "severity",
        ],
        severity=Severity.HIGH,
        runner=_q_epss_prioritized_findings,
    ),
}


def list_queries() -> list[QueryDefinition]:
    return sorted(QUERY_CATALOG.values(), key=lambda q: q.name)
