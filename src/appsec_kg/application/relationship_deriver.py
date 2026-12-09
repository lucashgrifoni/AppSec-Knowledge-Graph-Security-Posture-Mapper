"""RelationshipDeriver: add typed edges to a :class:`ParsedBundle` in place.

Single responsibility: derive relationships between entities already loaded
by :class:`WorkspaceLoader`. Does not call parsers, does not enrich.

The order of the ``derive`` steps is the contract that keeps ``graph.json``
byte-identical across runs of equivalent inputs - matches the historical
order baked into :class:`IngestService` before the P0-09b split.
"""

from __future__ import annotations

from datetime import UTC, datetime

from appsec_kg.application.parse_result import ParsedBundle, ValidationIssue
from appsec_kg.domain.entities import EnvironmentEntity, Exposure, VexStatement
from appsec_kg.domain.enums import RelationshipType, VexState
from appsec_kg.domain.relationships import make_edge


class RelationshipDeriver:
    """Append edges to ``bundle.relationships`` in the canonical order."""

    def __init__(self, *, now: datetime | None = None) -> None:
        self._now = (now or datetime.now(UTC)).astimezone(UTC)

    def derive(self, bundle: ParsedBundle) -> None:
        self._derive_environment_and_exposure(bundle)
        self._link_ownership(bundle)
        self._link_catalog(bundle)
        self._link_pipelines(bundle)
        self._link_findings(bundle)
        self._link_controls(bundle)
        self._link_exceptions(bundle)
        self._link_releases(bundle)
        self._link_threat_models(bundle)
        self._link_vex(bundle)

    # ------------------------------------------------------------------
    # Individual derivers
    # ------------------------------------------------------------------

    def _derive_environment_and_exposure(self, bundle: ParsedBundle) -> None:
        known_envs: dict[str, EnvironmentEntity] = {}
        for app in bundle.applications:
            exposure_id = f"exposure:{app.id}"
            exposure = Exposure(
                id=exposure_id,
                name=f"{app.name} exposure ({app.exposure.value})",
                description=None,
                observed_at=app.observed_at,
                provenance=app.provenance,
                exposure_type=app.exposure,
                target_id=app.id,
            )
            bundle.exposures.append(exposure)
            bundle.relationships.append(
                make_edge(
                    RelationshipType.APP_HAS_EXPOSURE,
                    app.id,
                    exposure.id,
                    observed_at=self._now,
                    provenance=app.provenance,
                )
            )
            for env in app.environments:
                env_id = f"env:{env.value}"
                if env_id not in known_envs:
                    env_entity = EnvironmentEntity(
                        id=env_id,
                        name=f"Environment {env.value}",
                        description=None,
                        observed_at=app.observed_at,
                        provenance=app.provenance,
                        environment_type=env,
                    )
                    known_envs[env_id] = env_entity
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.APP_DEPLOYED_IN_ENVIRONMENT,
                        app.id,
                        env_id,
                        observed_at=self._now,
                        provenance=app.provenance,
                    )
                )
        for service in bundle.services:
            exposure_id = f"exposure:{service.id}"
            exposure = Exposure(
                id=exposure_id,
                name=f"{service.name} exposure ({service.exposure.value})",
                description=None,
                observed_at=service.observed_at,
                provenance=service.provenance,
                exposure_type=service.exposure,
                target_id=service.id,
            )
            bundle.exposures.append(exposure)
            bundle.relationships.append(
                make_edge(
                    RelationshipType.SERVICE_HAS_EXPOSURE,
                    service.id,
                    exposure.id,
                    observed_at=self._now,
                    provenance=service.provenance,
                )
            )
        bundle.environments.extend(known_envs.values())

    def _link_ownership(self, bundle: ParsedBundle) -> None:
        owner_ids = {owner.id for owner in bundle.owners}
        for app in bundle.applications:
            if app.owner_id and app.owner_id in owner_ids:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.OWNS,
                        app.owner_id,
                        app.id,
                        observed_at=self._now,
                        provenance=app.provenance,
                    )
                )
        for repo in bundle.repositories:
            if repo.owner_id and repo.owner_id in owner_ids:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.OWNS,
                        repo.owner_id,
                        repo.id,
                        observed_at=self._now,
                        provenance=repo.provenance,
                    )
                )

    def _link_catalog(self, bundle: ParsedBundle) -> None:
        for repo in bundle.repositories:
            if repo.application_id:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.APP_HAS_REPOSITORY,
                        repo.application_id,
                        repo.id,
                        observed_at=self._now,
                        provenance=repo.provenance,
                    )
                )
        for service in bundle.services:
            bundle.relationships.append(
                make_edge(
                    RelationshipType.APP_HAS_SERVICE,
                    service.application_id,
                    service.id,
                    observed_at=self._now,
                    provenance=service.provenance,
                )
            )

    def _link_pipelines(self, bundle: ParsedBundle) -> None:
        for pipeline in bundle.pipelines:
            bundle.relationships.append(
                make_edge(
                    RelationshipType.REPO_HAS_PIPELINE,
                    pipeline.repository_id,
                    pipeline.id,
                    observed_at=self._now,
                    provenance=pipeline.provenance,
                )
            )

    def _link_findings(self, bundle: ParsedBundle) -> None:
        for finding in bundle.findings:
            if finding.application_id:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.APP_HAS_FINDING,
                        finding.application_id,
                        finding.id,
                        observed_at=self._now,
                        provenance=finding.provenance,
                    )
                )
            if finding.repository_id:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.REPO_HAS_FINDING,
                        finding.repository_id,
                        finding.id,
                        observed_at=self._now,
                        provenance=finding.provenance,
                    )
                )
            if finding.pipeline_id:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.PIPELINE_HAS_FINDING,
                        finding.pipeline_id,
                        finding.id,
                        observed_at=self._now,
                        provenance=finding.provenance,
                    )
                )

    def _link_controls(self, bundle: ParsedBundle) -> None:
        for control in bundle.controls:
            for app_id in control.covers_application_ids:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.CONTROL_COVERS_APP,
                        control.id,
                        app_id,
                        observed_at=self._now,
                        provenance=control.provenance,
                    )
                )
            for policy_id in control.policy_ids:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.CONTROL_ENFORCES_POLICY,
                        control.id,
                        policy_id,
                        observed_at=self._now,
                        provenance=control.provenance,
                    )
                )

    def _link_exceptions(self, bundle: ParsedBundle) -> None:
        for exc in bundle.exceptions:
            for finding_id in exc.finding_ids:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.EXCEPTION_COVERS_FINDING,
                        exc.id,
                        finding_id,
                        observed_at=self._now,
                        provenance=exc.provenance,
                    )
                )
            for control_id in exc.control_ids:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.EXCEPTION_COVERS_CONTROL,
                        exc.id,
                        control_id,
                        observed_at=self._now,
                        provenance=exc.provenance,
                    )
                )

    def _link_releases(self, bundle: ParsedBundle) -> None:
        for release in bundle.releases:
            bundle.relationships.append(
                make_edge(
                    RelationshipType.RELEASE_OF_APP,
                    release.id,
                    release.application_id,
                    observed_at=self._now,
                    provenance=release.provenance,
                )
            )
            for evidence_id in release.evidence_ids:
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.RELEASE_HAS_EVIDENCE,
                        release.id,
                        evidence_id,
                        observed_at=self._now,
                        provenance=release.provenance,
                    )
                )

    def _link_threat_models(self, bundle: ParsedBundle) -> None:
        for tm in bundle.threat_models:
            bundle.relationships.append(
                make_edge(
                    RelationshipType.APP_HAS_THREAT_MODEL,
                    tm.application_id,
                    tm.id,
                    observed_at=self._now,
                    provenance=tm.provenance,
                )
            )

    def _link_vex(self, bundle: ParsedBundle) -> None:
        if not bundle.vex_statements:
            return
        vuln_by_alias: dict[str, str] = {}
        for vuln in bundle.vulnerabilities:
            if vuln.cve_id:
                vuln_by_alias[vuln.cve_id.upper()] = vuln.id
            if vuln.ghsa_id:
                vuln_by_alias[vuln.ghsa_id.upper()] = vuln.id
            vuln_by_alias[vuln.id.upper()] = vuln.id

        sorted_statements = sorted(
            bundle.vex_statements,
            key=lambda v: (v.issued_at, v.issuer),
        )
        # The latest statement wins per vulnerability *and scope*: statements about two
        # products (or components) both stand, and the scorer picks, per application and
        # dependency, the latest one that applies.
        winning_by_scope: dict[tuple[str, str | None, str | None], VexStatement] = {}
        for stmt in sorted_statements:
            alias = stmt.affected_vulnerability_id.upper()
            vuln_id = vuln_by_alias.get(alias)
            if vuln_id is None:
                bundle.issues.append(
                    ValidationIssue(
                        level="warning",
                        code="vex-orphan-statement",
                        message=(
                            f"VEX statement {stmt.id} targets {stmt.affected_vulnerability_id} "
                            "but no matching vulnerability was loaded"
                        ),
                        source_path=stmt.provenance.source_path,
                        entity_id=stmt.id,
                    )
                )
                continue
            winning_by_scope[(vuln_id, stmt.product_id, stmt.affected_target_id)] = stmt

        application_refs = {a.id for a in bundle.applications} | {
            a.name for a in bundle.applications
        }
        for (vuln_id, _product, _target), stmt in winning_by_scope.items():
            message = self._unscoped_vex_message(stmt, application_refs)
            if message is not None:
                bundle.issues.append(
                    ValidationIssue(
                        level="warning",
                        code="vex-statement-unscoped",
                        message=message,
                        source_path=stmt.provenance.source_path,
                        entity_id=stmt.id,
                    )
                )
            bundle.relationships.append(
                make_edge(
                    RelationshipType.VEX_AFFECTS_VULNERABILITY,
                    stmt.id,
                    vuln_id,
                    observed_at=self._now,
                    provenance=stmt.provenance,
                )
            )

    @staticmethod
    def _unscoped_vex_message(stmt: VexStatement, application_refs: set[str]) -> str | None:
        """Why ``stmt`` is not scoped to a catalogued application, or ``None`` when it is
        (or when, unscoped, it clears nothing)."""
        if stmt.product_unmatched(application_refs):
            return (
                f"VEX statement {stmt.id} names product {stmt.product_id!r}, which no "
                "catalogued application matches by id or name, so it applies to no "
                f"application: its {stmt.state.value} on {stmt.affected_vulnerability_id} "
                "is ignored."
            )
        clears = stmt.state in (VexState.NOT_AFFECTED, VexState.FIXED)
        if not clears or stmt.scoped_application(application_refs) is not None:
            return None
        where = (
            f"in every application that depends on {stmt.affected_target_id}"
            if stmt.affected_target_id
            else "in every application"
        )
        return (
            f"VEX statement {stmt.id} names no catalogued application as its product, so its "
            f"{stmt.state.value} clears {stmt.affected_vulnerability_id} {where}."
        )


__all__ = ["RelationshipDeriver"]
