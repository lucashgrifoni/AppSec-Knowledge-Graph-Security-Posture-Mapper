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
    SEVERITY_ORDER,
    Criticality,
    EntityKind,
    ExceptionStatus,
    ExposureType,
    FindingStatus,
    RelationshipType,
    Severity,
    VexState,
)
from appsec_kg.domain.scoring import finding_is_open_risk, winning_vex_statement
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
        if isinstance(exc, ExceptionRecord) and exc.is_active_at(now):
            return exc
    return None


def _is_open_risk(graph: SecurityGraph, finding: Finding) -> bool:
    """Whether ``finding`` is still risk: :func:`finding_is_open_risk` with its exception."""
    excepted = (
        finding.finding_status is FindingStatus.ACCEPTED_RISK
        and _active_exception_for_finding(graph, finding.id) is not None
    )
    return finding_is_open_risk(finding.finding_status, excepted=excepted)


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
        if not _is_open_risk(graph, finding):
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
            if not _is_open_risk(graph, finding):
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


def _q_top_blast_radius_dependencies(graph: SecurityGraph) -> list[QueryRow]:
    """Vulnerable dependencies ranked by the number of applications they reach."""
    rows: list[QueryRow] = []
    for dep in _entities(graph, EntityKind.DEPENDENCY):
        if not isinstance(dep, Dependency):
            continue
        vuln_ids: list[str] = []
        max_severity = Severity.INFO
        for edge in graph.outgoing(dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY):
            vuln = graph.entity(edge.target_id)
            if isinstance(vuln, Vulnerability):
                vuln_ids.append(vuln.id)
                if SEVERITY_ORDER[vuln.severity] > SEVERITY_ORDER[max_severity]:
                    max_severity = vuln.severity
        if not vuln_ids:
            continue
        apps = _apps_of_repo_or_dep(graph, dep.id)
        if not apps:
            continue
        rows.append(
            {
                "dependency_id": dep.id,
                "package": dep.package_name,
                "version": dep.version,
                "vulnerabilities": ",".join(sorted(vuln_ids)),
                "max_severity": max_severity.value,
                "applications_reached": len(apps),
                "applications": ",".join(sorted(apps)),
            }
        )
    rows.sort(
        key=lambda r: (
            -int(r["applications_reached"]),
            -SEVERITY_ORDER[Severity(r["max_severity"])],
            r["dependency_id"],
        ),
    )
    return rows


def _q_secrets_active_in_default_branch(graph: SecurityGraph) -> list[QueryRow]:
    """Open gitleaks/secret-scan findings on the repository's default branch."""
    rows: list[QueryRow] = []
    for finding in _entities(graph, EntityKind.FINDING):
        if not isinstance(finding, Finding):
            continue
        if finding.tool not in ("gitleaks", "secret-scanning", "github-secret-scanning"):
            continue
        if not _is_open_risk(graph, finding):
            continue
        repo = graph.entity(finding.repository_id) if finding.repository_id else None
        rows.append(
            {
                "finding_id": finding.id,
                "rule_id": finding.rule_id or "",
                "tool": finding.tool,
                "repository_id": finding.repository_id or "",
                # Only a linked Repository knows its default branch; never guess one.
                "default_branch": repo.default_branch if isinstance(repo, Repository) else "",
                "location": finding.location or "",
                "severity": finding.severity.value,
            }
        )
    rows.sort(key=lambda r: (r["repository_id"], r["location"]))
    return rows


def _q_iac_misconfig_in_internet_facing(graph: SecurityGraph) -> list[QueryRow]:
    """IaC misconfiguration findings (Checkov/tfsec/Trivy IaC) on internet-facing apps."""
    iac_tools = {"checkov", "tfsec", "trivy-iac", "kubelinter", "kics"}
    rows: list[QueryRow] = []
    for finding in _entities(graph, EntityKind.FINDING):
        if not isinstance(finding, Finding):
            continue
        if finding.tool.lower() not in iac_tools:
            continue
        if not _is_open_risk(graph, finding):
            continue
        if not finding.application_id:
            continue
        app = graph.entity(finding.application_id)
        if not isinstance(app, Application) or app.exposure is not ExposureType.INTERNET_FACING:
            continue
        rows.append(
            {
                "finding_id": finding.id,
                "rule_id": finding.rule_id or "",
                "tool": finding.tool,
                "application_id": app.id,
                "application_name": app.name,
                "location": finding.location or "",
                "severity": finding.severity.value,
            }
        )
    rows.sort(key=lambda r: (r["application_id"], r["severity"], r["finding_id"]))
    return rows


def _q_pipelines_without_slsa_attestation(graph: SecurityGraph) -> list[QueryRow]:
    """Pipelines that produced an artifact but no SLSA-style attestation."""
    pipelines_with_attestation: set[str] = set()
    for att_edge in graph.relationships.values():
        if att_edge.type is RelationshipType.ATTESTATION_FOR_PIPELINE:
            pipelines_with_attestation.add(att_edge.target_id)
    rows: list[QueryRow] = []
    for pipeline in _entities(graph, EntityKind.PIPELINE):
        if not isinstance(pipeline, Pipeline):
            continue
        if pipeline.id in pipelines_with_attestation:
            continue
        # Only flag pipelines that produced something (otherwise nothing to attest).
        produced = any(
            edge.type is RelationshipType.PIPELINE_PRODUCES_ARTIFACT
            for edge in graph.outgoing(pipeline.id, RelationshipType.PIPELINE_PRODUCES_ARTIFACT)
        )
        if not produced:
            continue
        rows.append(
            {
                "pipeline_id": pipeline.id,
                "pipeline_name": pipeline.name,
                "repository_id": pipeline.repository_id,
                "platform": pipeline.platform,
            }
        )
    rows.sort(key=lambda r: r["pipeline_id"])
    return rows


def _q_controls_without_evidence(graph: SecurityGraph) -> list[QueryRow]:
    """Enforced controls with no evidence reference attached to any release."""
    controls_with_evidence: set[str] = set()
    for release in _entities(graph, EntityKind.RELEASE):
        if not isinstance(release, Release):
            continue
        for ev_id in release.evidence_ids:
            ev = graph.entity(ev_id)
            if ev is None:
                continue
            # Soft heuristic: when a release ships at least one piece of evidence,
            # the controls it covers are deemed "evidenced".
            for app_edge in graph.incoming(
                release.application_id, RelationshipType.CONTROL_COVERS_APP
            ):
                ctrl = graph.entity(app_edge.source_id)
                if isinstance(ctrl, Control):
                    controls_with_evidence.add(ctrl.id)
    rows: list[QueryRow] = []
    for control in _entities(graph, EntityKind.CONTROL):
        if not isinstance(control, Control) or not control.enforced:
            continue
        if control.id in controls_with_evidence:
            continue
        rows.append(
            {
                "control_id": control.id,
                "control_family": control.control_family,
                "covers_applications": ",".join(control.covers_application_ids),
            }
        )
    rows.sort(key=lambda r: r["control_id"])
    return rows


def _q_coverage_by_team(graph: SecurityGraph) -> list[QueryRow]:
    """Control-family coverage per owner/team."""
    owner_to_apps: dict[str, list[Application]] = {}
    for app in _entities(graph, EntityKind.APPLICATION):
        if not isinstance(app, Application) or not app.owner_id:
            continue
        owner_to_apps.setdefault(app.owner_id, []).append(app)

    rows: list[QueryRow] = []
    for owner_id, apps in owner_to_apps.items():
        owner = graph.entity(owner_id)
        team_name = getattr(owner, "team", owner_id)
        # Count covered/required across all apps belonging to the team.
        total_required = 0
        total_covered = 0
        missing: set[str] = set()
        for app in apps:
            required = _q_apps_without_threat_model.__module__  # placeholder no-op
            # Re-use the helper logic: control families required come from the same
            # mapping the scorer uses.
            from appsec_kg.application.scoring_service import _required_control_families

            req_families = _required_control_families(app.criticality)
            total_required += len(req_families)
            covered = set()
            for ctrl_edge in graph.incoming(app.id, RelationshipType.CONTROL_COVERS_APP):
                ctrl = graph.entity(ctrl_edge.source_id)
                if isinstance(ctrl, Control) and ctrl.enforced:
                    covered.add(ctrl.control_family)
            matched = [fam for fam in req_families if fam in covered]
            total_covered += len(matched)
            missing.update(fam for fam in req_families if fam not in covered)
            _ = required  # silence unused warning
        pct = int(round((total_covered / total_required) * 100)) if total_required else 100
        rows.append(
            {
                "owner_id": owner_id,
                "team": team_name,
                "applications": len(apps),
                "required_total": total_required,
                "covered_total": total_covered,
                "coverage_pct": pct,
                "missing_families": ",".join(sorted(missing)),
            }
        )
    rows.sort(key=lambda r: (-r["coverage_pct"], r["owner_id"]))
    return rows


def _q_applications_with_stale_threat_model(graph: SecurityGraph) -> list[QueryRow]:
    """Applications whose threat model has not been reviewed in the last 365 days."""
    now = datetime.now(UTC)
    stale_threshold_days = 365
    rows: list[QueryRow] = []
    for tm in _entities(graph, EntityKind.THREAT_MODEL):
        if not isinstance(tm, ThreatModel):
            continue
        if tm.last_reviewed_at is None:
            stale_days = None
            stale = True
        else:
            stale_days = (now - tm.last_reviewed_at).days
            stale = stale_days > stale_threshold_days
        if not stale:
            continue
        app = graph.entity(tm.application_id)
        rows.append(
            {
                "threat_model_id": tm.id,
                "application_id": tm.application_id,
                "application_name": getattr(app, "name", tm.application_id),
                "methodology": tm.methodology,
                "last_reviewed_at": tm.last_reviewed_at.date().isoformat()
                if tm.last_reviewed_at
                else "",
                "days_since_review": stale_days if stale_days is not None else -1,
            }
        )
    rows.sort(key=lambda r: (-(r["days_since_review"] or 0), r["application_id"]))
    return rows


def _q_exceptions_without_approver(graph: SecurityGraph) -> list[QueryRow]:
    """Active exceptions that carry no approver."""
    rows: list[QueryRow] = []
    for exc in _entities(graph, EntityKind.EXCEPTION):
        if not isinstance(exc, ExceptionRecord):
            continue
        if exc.exception_status is not ExceptionStatus.ACTIVE:
            continue
        if exc.approver and exc.approver.strip():
            continue
        rows.append(
            {
                "exception_id": exc.id,
                "name": exc.name,
                "finding_ids": ",".join(exc.finding_ids),
                "control_ids": ",".join(exc.control_ids),
                "expires_at": exc.expires_at.date().isoformat() if exc.expires_at else "",
            }
        )
    rows.sort(key=lambda r: r["exception_id"])
    return rows


def _q_releases_shipped_with_expired_controls(graph: SecurityGraph) -> list[QueryRow]:
    """Releases for applications that have an expired exception still active at the time."""
    now = datetime.now(UTC)
    rows: list[QueryRow] = []
    for release in _entities(graph, EntityKind.RELEASE):
        if not isinstance(release, Release):
            continue
        for exc in _entities(graph, EntityKind.EXCEPTION):
            if not isinstance(exc, ExceptionRecord):
                continue
            if exc.exception_status is not ExceptionStatus.EXPIRED and not (
                exc.expires_at and exc.expires_at <= now
            ):
                continue
            # Tie exception back to release via its application via finding ids.
            for app_edge in graph.outgoing(
                release.application_id, RelationshipType.APP_HAS_FINDING
            ):
                finding_id = app_edge.target_id
                if finding_id in exc.finding_ids:
                    rows.append(
                        {
                            "release_id": release.id,
                            "application_id": release.application_id,
                            "version": release.version,
                            "exception_id": exc.id,
                            "expires_at": exc.expires_at.date().isoformat()
                            if exc.expires_at
                            else "",
                        }
                    )
                    break
    # Deduplicate (release_id, exception_id) pairs.
    seen: set[tuple[str, str]] = set()
    unique_rows: list[QueryRow] = []
    for row in rows:
        key = (row["release_id"], row["exception_id"])
        if key in seen:
            continue
        seen.add(key)
        unique_rows.append(row)
    unique_rows.sort(key=lambda r: (r["release_id"], r["exception_id"]))
    return unique_rows


def _q_vex_suppressed_vulnerabilities(graph: SecurityGraph) -> list[QueryRow]:
    """VEX statements that currently clear a vulnerability, once per vulnerability.

    A statement is listed when, for some dependency of some application, it is the
    statement that decides the vulnerability there (:func:`winning_vex_statement`, as the
    scorer decides) and it says `not_affected` or `fixed`. Ingest links more than one
    statement per vulnerability, so a linked statement that a newer one supersedes, or that
    applies to no dependency, is not listed.
    """
    applications = [
        a for a in _entities(graph, EntityKind.APPLICATION) if isinstance(a, Application)
    ]
    application_refs = {a.id for a in applications} | {a.name for a in applications}
    clearing: dict[tuple[str, str], tuple[Vulnerability, VexStatement]] = {}
    for app in applications:
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for dep_edge in graph.outgoing(
                repo_edge.target_id, RelationshipType.REPO_HAS_DEPENDENCY
            ):
                dep = graph.entity(dep_edge.target_id)
                if not isinstance(dep, Dependency):
                    continue
                for vuln_edge in graph.outgoing(
                    dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY
                ):
                    vuln = graph.entity(vuln_edge.target_id)
                    if not isinstance(vuln, Vulnerability):
                        continue
                    statements = [
                        stmt
                        for edge in graph.incoming(
                            vuln.id, RelationshipType.VEX_AFFECTS_VULNERABILITY
                        )
                        if isinstance(stmt := graph.entity(edge.source_id), VexStatement)
                    ]
                    vex = winning_vex_statement(statements, app, dep, application_refs)
                    if vex is not None and vex.state in (VexState.NOT_AFFECTED, VexState.FIXED):
                        clearing[(vuln.id, vex.id)] = (vuln, vex)
    rows: list[QueryRow] = [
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
        for vuln, vex in clearing.values()
    ]
    rows.sort(key=lambda r: (r["issuer"], r["vulnerability_id"], r["vex_id"]))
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
    "top-blast-radius-dependencies": QueryDefinition(
        name="top-blast-radius-dependencies",
        description="Vulnerable dependencies ranked by how many applications they reach.",
        columns=[
            "dependency_id",
            "package",
            "version",
            "vulnerabilities",
            "max_severity",
            "applications_reached",
            "applications",
        ],
        severity=Severity.HIGH,
        runner=_q_top_blast_radius_dependencies,
    ),
    "secrets-active-in-default-branch": QueryDefinition(
        name="secrets-active-in-default-branch",
        description="Open secret-scan findings on repositories' default branches.",
        columns=[
            "finding_id",
            "rule_id",
            "tool",
            "repository_id",
            "default_branch",
            "location",
            "severity",
        ],
        severity=Severity.HIGH,
        runner=_q_secrets_active_in_default_branch,
    ),
    "iac-misconfig-in-internet-facing": QueryDefinition(
        name="iac-misconfig-in-internet-facing",
        description="IaC misconfiguration findings reported on internet-facing applications.",
        columns=[
            "finding_id",
            "rule_id",
            "tool",
            "application_id",
            "application_name",
            "location",
            "severity",
        ],
        severity=Severity.HIGH,
        runner=_q_iac_misconfig_in_internet_facing,
    ),
    "pipelines-without-slsa-attestation": QueryDefinition(
        name="pipelines-without-slsa-attestation",
        description="Pipelines that shipped an artifact without producing a SLSA-style attestation.",
        columns=[
            "pipeline_id",
            "pipeline_name",
            "repository_id",
            "platform",
        ],
        severity=Severity.MEDIUM,
        runner=_q_pipelines_without_slsa_attestation,
    ),
    "controls-without-evidence": QueryDefinition(
        name="controls-without-evidence",
        description="Enforced controls that have no evidence attached to any release.",
        columns=["control_id", "control_family", "covers_applications"],
        severity=Severity.MEDIUM,
        runner=_q_controls_without_evidence,
    ),
    "coverage-by-team": QueryDefinition(
        name="coverage-by-team",
        description="Aggregated control-family coverage percentage per owner/team.",
        columns=[
            "owner_id",
            "team",
            "applications",
            "required_total",
            "covered_total",
            "coverage_pct",
            "missing_families",
        ],
        severity=Severity.MEDIUM,
        runner=_q_coverage_by_team,
    ),
    "applications-with-stale-threat-model": QueryDefinition(
        name="applications-with-stale-threat-model",
        description="Applications whose threat model has not been reviewed in over 365 days.",
        columns=[
            "threat_model_id",
            "application_id",
            "application_name",
            "methodology",
            "last_reviewed_at",
            "days_since_review",
        ],
        severity=Severity.MEDIUM,
        runner=_q_applications_with_stale_threat_model,
    ),
    "exceptions-without-approver": QueryDefinition(
        name="exceptions-without-approver",
        description="Active exceptions registered without an approver.",
        columns=["exception_id", "name", "finding_ids", "control_ids", "expires_at"],
        severity=Severity.MEDIUM,
        runner=_q_exceptions_without_approver,
    ),
    "releases-shipped-with-expired-controls": QueryDefinition(
        name="releases-shipped-with-expired-controls",
        description="Releases for applications still tied to an expired exception.",
        columns=[
            "release_id",
            "application_id",
            "version",
            "exception_id",
            "expires_at",
        ],
        severity=Severity.HIGH,
        runner=_q_releases_shipped_with_expired_controls,
    ),
    "vex-suppressed-vulnerabilities": QueryDefinition(
        name="vex-suppressed-vulnerabilities",
        description=(
            "Vulnerabilities currently suppressed by a `not_affected` or `fixed` VEX statement: "
            "the latest statement that applies to a dependency of an application, as the "
            "score decides."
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
    """Return the active query catalog (built-ins + valid plugins) sorted by name."""
    merged: dict[str, QueryDefinition] = dict(QUERY_CATALOG)
    # Late import avoids a circular dependency at module load time.
    try:
        from appsec_kg.plugins import discover_queries

        for name, obj in discover_queries().items():
            if isinstance(obj, QueryDefinition):
                merged.setdefault(name, obj)
    except Exception:  # noqa: BLE001 - plugins must never break the catalog
        pass
    return sorted(merged.values(), key=lambda q: q.name)
