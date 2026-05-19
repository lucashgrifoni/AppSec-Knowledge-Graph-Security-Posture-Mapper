"""IngestService: turns a workspace directory into a :class:`ParsedBundle`.

Responsibilities
----------------
- Call each parser on the right file(s).
- Derive graph relationships that connect the entities.
- Emit non-fatal validation issues (missing cross-references, missing
  optional files) into the bundle so the CLI ``validate`` command can surface
  them without raising.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from appsec_kg.application.integrity_validator import IntegrityValidator
from appsec_kg.application.parse_result import ParsedBundle, ValidationIssue
from appsec_kg.application.workspace import WorkspaceLayout
from appsec_kg.domain.entities import EnvironmentEntity, Exposure, Provenance
from appsec_kg.domain.enums import (
    ConfidenceLevel,
    RelationshipType,
)
from appsec_kg.domain.relationships import Relationship, make_relationship_id
from appsec_kg.infrastructure.parsers.catalog_parser import (
    parse_applications,
    parse_owners,
    parse_repositories,
    parse_services,
)
from appsec_kg.infrastructure.parsers.controls_parser import (
    parse_controls,
    parse_exceptions,
    parse_policies,
)
from appsec_kg.infrastructure.parsers.cyclonedx_parser import parse_cyclonedx
from appsec_kg.infrastructure.parsers.epss_parser import EpssScore, load_epss_feed
from appsec_kg.infrastructure.parsers.kev_parser import KevEntry, load_kev_feed
from appsec_kg.infrastructure.parsers.opencre_parser import load_opencre_cache
from appsec_kg.infrastructure.parsers.osv_parser import parse_osv
from appsec_kg.infrastructure.parsers.pipeline_parser import parse_pipelines
from appsec_kg.infrastructure.parsers.releases_parser import parse_releases
from appsec_kg.infrastructure.parsers.sarif_parser import parse_sarif
from appsec_kg.infrastructure.parsers.scanner_parsers import (
    ScannerResult,
    parse_dependabot_alerts,
    parse_gitleaks,
    parse_grype,
    parse_trivy,
)
from appsec_kg.infrastructure.parsers.spdx_parser import parse_spdx
from appsec_kg.infrastructure.parsers.vex_parser import parse_vex
from appsec_kg.observability import get_logger

_logger = get_logger("ingest")


def _timed(phase: str, runner: Callable[[], int | None] | Callable[[], None]) -> None:
    """Run ``runner`` and emit a structured ``phase_done`` event."""
    log = _logger.bind(phase=phase)
    start = time.perf_counter()
    count = runner()
    duration_ms = int((time.perf_counter() - start) * 1000)
    extra = {"count": count} if isinstance(count, int) else {}
    log.info("phase_done", duration_ms=duration_ms, **extra)


class IngestService:
    """Orchestrates parsers and builds the parsed bundle + relationships.

    The orchestrator owns the high-level pipeline (load -> enrich -> derive
    relationships -> validate) but delegates standalone responsibilities to
    smaller services:

    - :class:`IntegrityValidator` runs the non-fatal cross-reference checks.
    """

    def __init__(self, *, now: datetime | None = None) -> None:
        self._now = (now or datetime.now(UTC)).astimezone(UTC)
        self._integrity = IntegrityValidator()

    @property
    def now(self) -> datetime:
        return self._now

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def ingest(
        self,
        workspace_root: str | Path,
        *,
        epss_feed_path: str | Path | None = None,
        kev_feed_path: str | Path | None = None,
        opencre_cache_path: str | Path | None = None,
    ) -> ParsedBundle:
        layout = WorkspaceLayout(root=Path(workspace_root).resolve())
        bundle = ParsedBundle()

        if not layout.root.is_dir():
            raise FileNotFoundError(f"workspace not found: {layout.root}")

        run_log = _logger.bind(workspace=str(layout.root))
        run_log.info("ingest_start")
        run_started = time.perf_counter()

        _timed("load_catalog", lambda: self._load_catalog(layout, bundle))
        _timed("load_pipelines", lambda: self._load_pipelines(layout, bundle))
        _timed("load_sarif", lambda: self._load_sarif(layout, bundle))
        _timed("load_sboms", lambda: self._load_sboms(layout, bundle))
        _timed("load_spdx", lambda: self._load_spdx(layout, bundle))
        _timed("load_osv", lambda: self._load_osv(layout, bundle))
        _timed("load_scanners", lambda: self._load_scanners(layout, bundle))
        _timed("load_vex", lambda: self._load_vex(layout, bundle))
        if epss_feed_path:
            _timed(
                "enrich_epss",
                lambda: self._enrich_epss(Path(epss_feed_path), bundle),
            )
        if kev_feed_path:
            _timed(
                "enrich_kev",
                lambda: self._enrich_kev(Path(kev_feed_path), bundle),
            )
        _timed("load_controls", lambda: self._load_controls(layout, bundle))
        if opencre_cache_path:
            _timed(
                "enrich_opencre",
                lambda: self._enrich_opencre(Path(opencre_cache_path), bundle),
            )
        _timed("load_releases", lambda: self._load_releases(layout, bundle))

        _timed(
            "derive_environment_and_exposure", lambda: self._derive_environment_and_exposure(bundle)
        )
        _timed("link_ownership", lambda: self._link_ownership(bundle))
        _timed("link_catalog", lambda: self._link_catalog(bundle))
        _timed("link_pipelines", lambda: self._link_pipelines(bundle))
        _timed("link_findings", lambda: self._link_findings(bundle))
        _timed("link_controls", lambda: self._link_controls(bundle))
        _timed("link_exceptions", lambda: self._link_exceptions(bundle))
        _timed("link_releases", lambda: self._link_releases(bundle))
        _timed("link_threat_models", lambda: self._link_threat_models(bundle))
        _timed("link_vex", lambda: self._link_vex(bundle))
        _timed("validate_integrity", lambda: self._validate_integrity(bundle))

        run_log.info(
            "ingest_done",
            duration_ms=int((time.perf_counter() - run_started) * 1000),
            entities=sum(bundle.counts().values()),
            issues=len(bundle.issues),
        )

        # Deterministic ordering for downstream determinism.
        bundle.relationships.sort(key=lambda r: r.id)
        return bundle

    # ------------------------------------------------------------------
    # Loading
    # ------------------------------------------------------------------

    def _load_catalog(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        if layout.owners_file.is_file():
            bundle.owners.extend(
                parse_owners(
                    layout.owners_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.owners_file),
                )
            )
        else:
            bundle.issues.append(
                ValidationIssue(
                    level="warning",
                    code="missing-file",
                    message="Optional file catalog/owners.yaml not found",
                    source_path=layout.relative(layout.owners_file),
                )
            )

        if layout.applications_file.is_file():
            bundle.applications.extend(
                parse_applications(
                    layout.applications_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.applications_file),
                )
            )

        if layout.repositories_file.is_file():
            bundle.repositories.extend(
                parse_repositories(
                    layout.repositories_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.repositories_file),
                )
            )

        if layout.services_file.is_file():
            bundle.services.extend(
                parse_services(
                    layout.services_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.services_file),
                )
            )

    def _load_pipelines(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        if layout.pipelines_file.is_file():
            bundle.pipelines.extend(
                parse_pipelines(
                    layout.pipelines_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.pipelines_file),
                )
            )

    def _load_sarif(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        for sarif_path in layout.sarif_files():
            bundle.findings.extend(
                parse_sarif(
                    sarif_path,
                    ingested_at=self._now,
                    source_path=layout.relative(sarif_path),
                )
            )

    def _load_sboms(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        seen_dep_ids: set[str] = {d.id for d in bundle.dependencies}
        seen_vuln_ids: set[str] = {v.id for v in bundle.vulnerabilities}
        app_id_to_repo_ids: dict[str, list[str]] = {}
        for repo in bundle.repositories:
            if repo.application_id:
                app_id_to_repo_ids.setdefault(repo.application_id, []).append(repo.id)

        for sbom_path in layout.sbom_files():
            result = parse_cyclonedx(
                sbom_path,
                ingested_at=self._now,
                source_path=layout.relative(sbom_path),
            )
            if result.artifact is None:
                continue
            bundle.artifacts.append(result.artifact)
            for dep in result.dependencies:
                if dep.id not in seen_dep_ids:
                    bundle.dependencies.append(dep)
                    seen_dep_ids.add(dep.id)
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.ARTIFACT_HAS_DEPENDENCY,
                        result.artifact.id,
                        dep.id,
                        provenance=dep.provenance,
                    )
                )
                # Tie the dependency directly to every repository that belongs
                # to the application the SBOM came from, so queries can scope
                # dependencies per repo without crossing artefacts.
                for repo_id in app_id_to_repo_ids.get(result.artifact.application_id, []):
                    bundle.relationships.append(
                        self._edge(
                            RelationshipType.REPO_HAS_DEPENDENCY,
                            repo_id,
                            dep.id,
                            provenance=dep.provenance,
                        )
                    )
            for vuln in result.vulnerabilities:
                if vuln.id not in seen_vuln_ids:
                    bundle.vulnerabilities.append(vuln)
                    seen_vuln_ids.add(vuln.id)
            for dep_id, vuln_ids in result.dependency_to_vulnerabilities.items():
                for vuln_id in vuln_ids:
                    bundle.relationships.append(
                        self._edge(
                            RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
                            dep_id,
                            vuln_id,
                            provenance=result.vulnerabilities[0].provenance,
                        )
                    )

    def _load_scanners(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        seen_finding_ids: set[str] = {f.id for f in bundle.findings}
        seen_vuln_ids: set[str] = {v.id for v in bundle.vulnerabilities}
        dep_index: dict[str, str] = {}
        for dep in bundle.dependencies:
            dep_index[dep.id] = dep.id
            dep_index[f"dep:{dep.ecosystem.lower()}:{dep.package_name}@{dep.version}"] = dep.id
            dep_index[f"dep:{dep.ecosystem.lower()}:{dep.package_name}"] = dep.id

        sources: list[tuple[str, Callable[[], list[ScannerResult]]]] = [
            (
                "trivy",
                lambda: [
                    parse_trivy(p, ingested_at=self._now, source_path=layout.relative(p))
                    for p in layout.trivy_files()
                ],
            ),
            (
                "grype",
                lambda: [
                    parse_grype(p, ingested_at=self._now, source_path=layout.relative(p))
                    for p in layout.grype_files()
                ],
            ),
            (
                "gitleaks",
                lambda: [
                    parse_gitleaks(p, ingested_at=self._now, source_path=layout.relative(p))
                    for p in layout.gitleaks_files()
                ],
            ),
            (
                "dependabot",
                lambda: [
                    parse_dependabot_alerts(
                        p, ingested_at=self._now, source_path=layout.relative(p)
                    )
                    for p in layout.dependabot_files()
                ],
            ),
        ]

        for tool, factory in sources:
            for result in factory():
                for vuln in result.vulnerabilities:
                    if vuln.id in seen_vuln_ids:
                        continue
                    bundle.vulnerabilities.append(vuln)
                    seen_vuln_ids.add(vuln.id)
                for finding in result.findings:
                    if finding.id in seen_finding_ids:
                        continue
                    bundle.findings.append(finding)
                    seen_finding_ids.add(finding.id)
                for pkg_key, vuln_ids in result.package_to_vuln_ids.items():
                    dep_id = dep_index.get(pkg_key)
                    if not dep_id:
                        continue
                    for vid in vuln_ids:
                        if vid not in seen_vuln_ids:
                            continue
                        provenance = next(
                            (v.provenance for v in result.vulnerabilities if v.id == vid),
                            None,
                        )
                        if provenance is None:
                            continue
                        bundle.relationships.append(
                            self._edge(
                                RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
                                dep_id,
                                vid,
                                provenance=provenance,
                            )
                        )
                _logger.info(
                    "scanner_ingested",
                    tool=tool,
                    findings=len(result.findings),
                    vulnerabilities=len(result.vulnerabilities),
                )

    def _load_spdx(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        if not layout.spdx_files():
            return
        seen_dep_ids: set[str] = {d.id for d in bundle.dependencies}
        app_id_to_repo_ids: dict[str, list[str]] = {}
        for repo in bundle.repositories:
            if repo.application_id:
                app_id_to_repo_ids.setdefault(repo.application_id, []).append(repo.id)

        for spdx_path in layout.spdx_files():
            result = parse_spdx(
                spdx_path,
                ingested_at=self._now,
                source_path=layout.relative(spdx_path),
            )
            if result.artifact is None:
                continue
            bundle.artifacts.append(result.artifact)
            for dep in result.dependencies:
                if dep.id not in seen_dep_ids:
                    bundle.dependencies.append(dep)
                    seen_dep_ids.add(dep.id)
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.ARTIFACT_HAS_DEPENDENCY,
                        result.artifact.id,
                        dep.id,
                        provenance=dep.provenance,
                    )
                )
                for repo_id in app_id_to_repo_ids.get(result.artifact.application_id or "", []):
                    bundle.relationships.append(
                        self._edge(
                            RelationshipType.REPO_HAS_DEPENDENCY,
                            repo_id,
                            dep.id,
                            provenance=dep.provenance,
                        )
                    )

    def _load_osv(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        if not layout.osv_files():
            return
        seen_vuln_by_alias: dict[str, str] = {}
        for vuln in bundle.vulnerabilities:
            if vuln.cve_id:
                seen_vuln_by_alias[vuln.cve_id] = vuln.id
            if vuln.ghsa_id:
                seen_vuln_by_alias[vuln.ghsa_id] = vuln.id
        seen_vuln_ids: set[str] = {v.id for v in bundle.vulnerabilities}
        dep_lookup: dict[str, str] = {dep.id: dep.id for dep in bundle.dependencies}
        # Also index dependencies by ecosystem+name@version so OSV without
        # PURL can still correlate.
        for dep in bundle.dependencies:
            dep_lookup[f"dep:{dep.ecosystem.lower()}:{dep.package_name}@{dep.version}"] = dep.id

        for osv_path in layout.osv_files():
            result = parse_osv(
                osv_path,
                ingested_at=self._now,
                source_path=layout.relative(osv_path),
            )
            # Map this OSV record's synthetic vuln id back to the canonical
            # one already in the bundle when CVE/GHSA aliases match.
            osv_id_to_canonical: dict[str, str] = {}
            for vuln in result.vulnerabilities:
                canonical = None
                for alias in (vuln.cve_id, vuln.ghsa_id):
                    if alias and alias in seen_vuln_by_alias:
                        canonical = seen_vuln_by_alias[alias]
                        break
                if canonical:
                    osv_id_to_canonical[vuln.id] = canonical
                    continue
                if vuln.id in seen_vuln_ids:
                    continue
                bundle.vulnerabilities.append(vuln)
                seen_vuln_ids.add(vuln.id)
                if vuln.cve_id:
                    seen_vuln_by_alias[vuln.cve_id] = vuln.id
                if vuln.ghsa_id:
                    seen_vuln_by_alias[vuln.ghsa_id] = vuln.id

            for pkg_key, vuln_ids in result.package_to_vuln_ids.items():
                dep_id = dep_lookup.get(pkg_key)
                if not dep_id:
                    continue
                for raw_vuln_id in vuln_ids:
                    vuln_id = osv_id_to_canonical.get(raw_vuln_id, raw_vuln_id)
                    if vuln_id not in seen_vuln_ids:
                        continue
                    provenance = next(
                        (v.provenance for v in result.vulnerabilities if v.id == raw_vuln_id),
                        None,
                    )
                    if provenance is None:
                        continue
                    bundle.relationships.append(
                        self._edge(
                            RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
                            dep_id,
                            vuln_id,
                            provenance=provenance,
                        )
                    )

    def _load_vex(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        for vex_path in layout.vex_files():
            statements = parse_vex(
                vex_path,
                ingested_at=self._now,
                source_path=layout.relative(vex_path),
            )
            bundle.vex_statements.extend(statements)

    def _enrich_epss(self, feed_path: Path, bundle: ParsedBundle) -> int:
        scores = load_epss_feed(feed_path)
        if not scores:
            return 0
        matched = 0
        unmatched_cves: list[str] = []
        for vuln in list(bundle.vulnerabilities):
            if not vuln.cve_id:
                continue
            cve = vuln.cve_id.upper()
            entry: EpssScore | None = scores.get(cve)
            if entry is None:
                unmatched_cves.append(cve)
                continue
            updated = vuln.model_copy(
                update={
                    "epss_score": entry.epss,
                    "epss_percentile": entry.percentile,
                    "epss_observed_at": entry.observed_at,
                }
            )
            bundle.replace_vulnerability(updated)
            matched += 1
        if unmatched_cves:
            _logger.info(
                "epss_feed_missing_cves",
                missing=len(unmatched_cves),
                sample=unmatched_cves[:5],
            )
        _logger.info("epss_enrichment", matched=matched, feed=str(feed_path))
        return matched

    def _enrich_opencre(self, cache_path: Path, bundle: ParsedBundle) -> int:
        catalog = load_opencre_cache(cache_path)
        if not catalog:
            return 0
        matched = 0
        for idx, control in enumerate(list(bundle.controls)):
            if not control.cre_id:
                continue
            entry = catalog.get(control.cre_id)
            if entry is None:
                continue
            merged = dict(control.framework_mappings)
            for fw, ids in entry.frameworks.items():
                existing = set(merged.get(fw, []))
                existing.update(ids)
                merged[fw] = sorted(existing)
            bundle.controls[idx] = control.model_copy(update={"framework_mappings": merged})
            matched += 1
        _logger.info("opencre_enrichment", matched=matched, feed=str(cache_path))
        return matched

    def _enrich_kev(self, feed_path: Path, bundle: ParsedBundle) -> int:
        entries = load_kev_feed(feed_path)
        if not entries:
            return 0
        matched = 0
        for vuln in list(bundle.vulnerabilities):
            if not vuln.cve_id:
                continue
            entry: KevEntry | None = entries.get(vuln.cve_id.upper())
            if entry is None:
                continue
            updated = vuln.model_copy(
                update={
                    "kev_listed": True,
                    "kev_added_at": entry.added_at,
                    "kev_short_description": entry.short_description,
                    "kev_ransomware_use": entry.ransomware_use,
                }
            )
            bundle.replace_vulnerability(updated)
            matched += 1
        _logger.info("kev_enrichment", matched=matched, feed=str(feed_path))
        return matched

    def _load_controls(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        if layout.policies_file.is_file():
            bundle.policies.extend(
                parse_policies(
                    layout.policies_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.policies_file),
                )
            )
        if layout.controls_file.is_file():
            bundle.controls.extend(
                parse_controls(
                    layout.controls_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.controls_file),
                )
            )
        if layout.exceptions_file.is_file():
            bundle.exceptions.extend(
                parse_exceptions(
                    layout.exceptions_file,
                    ingested_at=self._now,
                    source_path=layout.relative(layout.exceptions_file),
                )
            )

    def _load_releases(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        if layout.releases_file.is_file():
            result = parse_releases(
                layout.releases_file,
                ingested_at=self._now,
                source_path=layout.relative(layout.releases_file),
            )
            bundle.releases.extend(result.releases)
            bundle.evidence.extend(result.evidence)
            bundle.threat_models.extend(result.threat_models)

    # ------------------------------------------------------------------
    # Derivation and linking
    # ------------------------------------------------------------------

    def _derive_environment_and_exposure(self, bundle: ParsedBundle) -> None:
        known_envs: dict[str, EnvironmentEntity] = {}
        for app in bundle.applications:
            # Exposure entity per app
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
                self._edge(
                    RelationshipType.APP_HAS_EXPOSURE,
                    app.id,
                    exposure.id,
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
                    self._edge(
                        RelationshipType.APP_DEPLOYED_IN_ENVIRONMENT,
                        app.id,
                        env_id,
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
                self._edge(
                    RelationshipType.SERVICE_HAS_EXPOSURE,
                    service.id,
                    exposure.id,
                    provenance=service.provenance,
                )
            )
        bundle.environments.extend(known_envs.values())

    def _link_ownership(self, bundle: ParsedBundle) -> None:
        owner_ids = {owner.id for owner in bundle.owners}
        for app in bundle.applications:
            if app.owner_id and app.owner_id in owner_ids:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.OWNS,
                        app.owner_id,
                        app.id,
                        provenance=app.provenance,
                    )
                )
        for repo in bundle.repositories:
            if repo.owner_id and repo.owner_id in owner_ids:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.OWNS,
                        repo.owner_id,
                        repo.id,
                        provenance=repo.provenance,
                    )
                )

    def _link_catalog(self, bundle: ParsedBundle) -> None:
        for repo in bundle.repositories:
            if repo.application_id:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.APP_HAS_REPOSITORY,
                        repo.application_id,
                        repo.id,
                        provenance=repo.provenance,
                    )
                )
        for service in bundle.services:
            bundle.relationships.append(
                self._edge(
                    RelationshipType.APP_HAS_SERVICE,
                    service.application_id,
                    service.id,
                    provenance=service.provenance,
                )
            )

    def _link_pipelines(self, bundle: ParsedBundle) -> None:
        for pipeline in bundle.pipelines:
            bundle.relationships.append(
                self._edge(
                    RelationshipType.REPO_HAS_PIPELINE,
                    pipeline.repository_id,
                    pipeline.id,
                    provenance=pipeline.provenance,
                )
            )

    def _link_findings(self, bundle: ParsedBundle) -> None:
        for finding in bundle.findings:
            if finding.application_id:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.APP_HAS_FINDING,
                        finding.application_id,
                        finding.id,
                        provenance=finding.provenance,
                    )
                )
            if finding.repository_id:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.REPO_HAS_FINDING,
                        finding.repository_id,
                        finding.id,
                        provenance=finding.provenance,
                    )
                )
            if finding.pipeline_id:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.PIPELINE_HAS_FINDING,
                        finding.pipeline_id,
                        finding.id,
                        provenance=finding.provenance,
                    )
                )

    def _link_controls(self, bundle: ParsedBundle) -> None:
        for control in bundle.controls:
            for app_id in control.covers_application_ids:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.CONTROL_COVERS_APP,
                        control.id,
                        app_id,
                        provenance=control.provenance,
                    )
                )
            for policy_id in control.policy_ids:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.CONTROL_ENFORCES_POLICY,
                        control.id,
                        policy_id,
                        provenance=control.provenance,
                    )
                )

    def _link_exceptions(self, bundle: ParsedBundle) -> None:
        for exc in bundle.exceptions:
            for finding_id in exc.finding_ids:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.EXCEPTION_COVERS_FINDING,
                        exc.id,
                        finding_id,
                        provenance=exc.provenance,
                    )
                )
            for control_id in exc.control_ids:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.EXCEPTION_COVERS_CONTROL,
                        exc.id,
                        control_id,
                        provenance=exc.provenance,
                    )
                )

    def _link_releases(self, bundle: ParsedBundle) -> None:
        for release in bundle.releases:
            bundle.relationships.append(
                self._edge(
                    RelationshipType.RELEASE_OF_APP,
                    release.id,
                    release.application_id,
                    provenance=release.provenance,
                )
            )
            for evidence_id in release.evidence_ids:
                bundle.relationships.append(
                    self._edge(
                        RelationshipType.RELEASE_HAS_EVIDENCE,
                        release.id,
                        evidence_id,
                        provenance=release.provenance,
                    )
                )

    def _link_threat_models(self, bundle: ParsedBundle) -> None:
        for tm in bundle.threat_models:
            bundle.relationships.append(
                self._edge(
                    RelationshipType.APP_HAS_THREAT_MODEL,
                    tm.application_id,
                    tm.id,
                    provenance=tm.provenance,
                )
            )

    def _link_vex(self, bundle: ParsedBundle) -> None:
        if not bundle.vex_statements:
            return
        # Group vulns by aliases for O(1) match.
        vuln_by_alias: dict[str, str] = {}
        for vuln in bundle.vulnerabilities:
            if vuln.cve_id:
                vuln_by_alias[vuln.cve_id.upper()] = vuln.id
            if vuln.ghsa_id:
                vuln_by_alias[vuln.ghsa_id.upper()] = vuln.id
            vuln_by_alias[vuln.id.upper()] = vuln.id

        # When multiple VEX statements target the same vulnerability, keep the
        # most recently issued one (tie-break by issuer alphabetical).
        sorted_statements = sorted(
            bundle.vex_statements,
            key=lambda v: (v.issued_at, v.issuer),
        )
        winning_by_vuln: dict[str, str] = {}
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
            winning_by_vuln[vuln_id] = stmt.id

        for vuln_id, stmt_id in winning_by_vuln.items():
            stmt = next(s for s in bundle.vex_statements if s.id == stmt_id)
            bundle.relationships.append(
                self._edge(
                    RelationshipType.VEX_AFFECTS_VULNERABILITY,
                    stmt.id,
                    vuln_id,
                    provenance=stmt.provenance,
                )
            )

    # ------------------------------------------------------------------
    # Integrity validation (non-fatal) - delegates to IntegrityValidator
    # ------------------------------------------------------------------

    def _validate_integrity(self, bundle: ParsedBundle) -> None:
        self._integrity.validate(bundle)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _edge(
        self,
        rel_type: RelationshipType,
        source_id: str,
        target_id: str,
        *,
        provenance: Provenance,
        properties: dict[str, str | int | float | bool] | None = None,
    ) -> Relationship:
        return Relationship(
            id=make_relationship_id(rel_type, source_id, target_id),
            type=rel_type,
            source_id=source_id,
            target_id=target_id,
            observed_at=self._now,
            confidence=ConfidenceLevel.HIGH,
            properties=properties or {},
            provenance=provenance,
        )
