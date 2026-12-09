"""IntegrityValidator: emit non-fatal :class:`ValidationIssue` records for a bundle.

The validator never raises - parsers and the rest of the ingest pipeline
deliberately keep going so the CLI ``validate`` command can surface every
issue at once. It is a pure function over an already-loaded
:class:`ParsedBundle`; extracting it from :class:`IngestService` cuts ~150
lines from the orchestrator without changing behavior.
"""

from __future__ import annotations

from datetime import UTC, datetime

from appsec_kg.application.parse_result import ParsedBundle, ValidationIssue
from appsec_kg.domain.enums import FindingStatus


class IntegrityValidator:
    """Append cross-reference issues to ``bundle.issues``."""

    def __init__(self, *, now: datetime | None = None) -> None:
        # Decides which exceptions are still active for `accepted-risk-without-exception`.
        self._now = (now or datetime.now(UTC)).astimezone(UTC)

    def validate(self, bundle: ParsedBundle) -> None:
        known_apps = {a.id for a in bundle.applications}
        known_repos = {r.id for r in bundle.repositories}
        known_owners = {o.id for o in bundle.owners}
        known_controls = {c.id for c in bundle.controls}
        known_policies = {p.id for p in bundle.policies}
        known_findings = {f.id for f in bundle.findings}

        for repo in bundle.repositories:
            if not repo.owner_id:
                bundle.issues.append(
                    ValidationIssue(
                        level="warning",
                        code="repo-no-owner",
                        message="Repository declares no owner_id",
                        source_path=repo.provenance.source_path,
                        entity_id=repo.id,
                    )
                )
            elif repo.owner_id not in known_owners:
                bundle.issues.append(
                    ValidationIssue(
                        level="warning",
                        code="repo-owner-unresolved",
                        message=f"Repository references unknown owner_id={repo.owner_id!r}",
                        source_path=repo.provenance.source_path,
                        entity_id=repo.id,
                    )
                )
            if repo.application_id and repo.application_id not in known_apps:
                bundle.issues.append(
                    ValidationIssue(
                        level="error",
                        code="repo-app-unresolved",
                        message=(
                            f"Repository references unknown application_id={repo.application_id!r}"
                        ),
                        source_path=repo.provenance.source_path,
                        entity_id=repo.id,
                    )
                )
        for service in bundle.services:
            if service.application_id not in known_apps:
                bundle.issues.append(
                    ValidationIssue(
                        level="error",
                        code="service-app-unresolved",
                        message=(
                            f"Service references unknown application_id={service.application_id!r}"
                        ),
                        source_path=service.provenance.source_path,
                        entity_id=service.id,
                    )
                )
        for pipeline in bundle.pipelines:
            if pipeline.repository_id not in known_repos:
                bundle.issues.append(
                    ValidationIssue(
                        level="error",
                        code="pipeline-repo-unresolved",
                        message=(
                            f"Pipeline references unknown repository_id={pipeline.repository_id!r}"
                        ),
                        source_path=pipeline.provenance.source_path,
                        entity_id=pipeline.id,
                    )
                )
        for control in bundle.controls:
            for app_id in control.covers_application_ids:
                if app_id not in known_apps:
                    bundle.issues.append(
                        ValidationIssue(
                            level="warning",
                            code="control-app-unresolved",
                            message=f"Control covers unknown application_id={app_id!r}",
                            source_path=control.provenance.source_path,
                            entity_id=control.id,
                        )
                    )
            for policy_id in control.policy_ids:
                if policy_id not in known_policies:
                    bundle.issues.append(
                        ValidationIssue(
                            level="warning",
                            code="control-policy-unresolved",
                            message=f"Control references unknown policy_id={policy_id!r}",
                            source_path=control.provenance.source_path,
                            entity_id=control.id,
                        )
                    )
        for exc in bundle.exceptions:
            for finding_id in exc.finding_ids:
                if finding_id not in known_findings:
                    bundle.issues.append(
                        ValidationIssue(
                            level="info",
                            code="exception-finding-unresolved",
                            message=(
                                f"Exception covers unknown finding_id={finding_id!r}; "
                                "this is acceptable if the finding was closed since."
                            ),
                            source_path=exc.provenance.source_path,
                            entity_id=exc.id,
                        )
                    )
            for control_id in exc.control_ids:
                if control_id not in known_controls:
                    bundle.issues.append(
                        ValidationIssue(
                            level="warning",
                            code="exception-control-unresolved",
                            message=f"Exception references unknown control_id={control_id!r}",
                            source_path=exc.provenance.source_path,
                            entity_id=exc.id,
                        )
                    )
        for tm in bundle.threat_models:
            if tm.application_id not in known_apps:
                bundle.issues.append(
                    ValidationIssue(
                        level="error",
                        code="threat-model-app-unresolved",
                        message=(
                            f"Threat model references unknown application_id={tm.application_id!r}"
                        ),
                        source_path=tm.provenance.source_path,
                        entity_id=tm.id,
                    )
                )
        for release in bundle.releases:
            if release.application_id not in known_apps:
                bundle.issues.append(
                    ValidationIssue(
                        level="error",
                        code="release-app-unresolved",
                        message=(
                            f"Release references unknown application_id={release.application_id!r}"
                        ),
                        source_path=release.provenance.source_path,
                        entity_id=release.id,
                    )
                )
        accepted = {
            finding_id
            for exc in bundle.exceptions
            if exc.is_active_at(self._now)
            for finding_id in exc.finding_ids
        }
        for finding in bundle.findings:
            if finding.finding_status is FindingStatus.ACCEPTED_RISK and finding.id not in accepted:
                bundle.issues.append(
                    ValidationIssue(
                        level="warning",
                        code="accepted-risk-without-exception",
                        message=(
                            "Finding is marked accepted_risk, but no active exception in "
                            "controls/exceptions.yaml covers it, so it still counts as open "
                            "risk in the score, the risk queries and the gate."
                        ),
                        source_path=finding.provenance.source_path,
                        entity_id=finding.id,
                    )
                )
            if finding.application_id and finding.application_id not in known_apps:
                bundle.issues.append(
                    ValidationIssue(
                        level="info",
                        code="finding-app-unresolved",
                        message=(
                            f"Finding references unknown application_id={finding.application_id!r}"
                        ),
                        source_path=finding.provenance.source_path,
                        entity_id=finding.id,
                    )
                )


__all__ = ["IntegrityValidator"]
