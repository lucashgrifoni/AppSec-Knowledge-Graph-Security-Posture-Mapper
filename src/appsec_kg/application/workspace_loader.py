"""WorkspaceLoader: turn a :class:`WorkspaceLayout` into a :class:`ParsedBundle`.

Single responsibility: read every supported file format from the workspace
and call the matching parser. Loader **does not** derive cross-entity edges
(see :class:`RelationshipDeriver`) and **does not** enrich vulnerabilities
(EPSS / KEV / OpenCRE remain on :class:`IngestService`).

The order of the ``_load_*`` calls is the contract that keeps ``graph.json``
byte-identical across runs of equivalent inputs - matches the historical
order baked into :class:`IngestService` before the P0-09b split.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from appsec_kg.application.parse_result import ParsedBundle, ValidationIssue
from appsec_kg.application.workspace import WorkspaceLayout
from appsec_kg.domain.entities import Artifact, Sbom
from appsec_kg.domain.enums import RelationshipType
from appsec_kg.domain.relationships import make_edge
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

_logger = get_logger("workspace_loader")


class WorkspaceLoader:
    """Read every supported file format from a workspace into a ParsedBundle."""

    def __init__(self, *, now: datetime | None = None) -> None:
        self._now = (now or datetime.now(UTC)).astimezone(UTC)

    def load(self, layout: WorkspaceLayout) -> ParsedBundle:
        """Load every supported file. Caller passes the layout already validated as a dir."""
        bundle = ParsedBundle()
        # Order matters: it preserves graph.json byte-equality with the original IngestService.
        self._load_catalog(layout, bundle)
        self._load_pipelines(layout, bundle)
        self._load_sarif(layout, bundle)
        self._load_sboms(layout, bundle)
        self._load_spdx(layout, bundle)
        self._load_osv(layout, bundle)
        self._load_scanners(layout, bundle)
        self._load_vex(layout, bundle)
        return bundle

    def load_controls(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        """Controls are loaded after enrichment so we expose the call separately."""
        self._load_controls(layout, bundle)

    def load_releases(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        """Releases load after controls (and after OpenCRE enrichment of controls)."""
        self._load_releases(layout, bundle)

    # ------------------------------------------------------------------
    # Individual loaders (private; preserved verbatim from IngestService)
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

    def _record_sbom(
        self,
        bundle: ParsedBundle,
        sbom: Sbom,
        artifact: Artifact | None,
        *,
        source_path: str,
    ) -> None:
        """Add an SBOM document to the bundle, making a dropped duplicate visible.

        Two documents that resolve to the same id used to be silently deduplicated while
        `graph.json` metadata still counted both, so the artifact positively asserted
        coverage the graph did not have.
        """
        if any(existing.id == sbom.id for existing in bundle.sbom_documents):
            bundle.issues.append(
                ValidationIssue(
                    level="warning",
                    code="sbom-duplicate-id",
                    message=(
                        f"another SBOM document already produced id {sbom.id!r}; "
                        "this document is not added to the graph."
                    ),
                    source_path=source_path,
                    entity_id=sbom.id,
                )
            )
            return
        bundle.sbom_documents.append(sbom)
        if artifact is not None:
            bundle.relationships.append(
                make_edge(
                    RelationshipType.SBOM_DESCRIBES_ARTIFACT,
                    sbom.id,
                    artifact.id,
                    observed_at=self._now,
                    provenance=sbom.provenance,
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
            relative_path = layout.relative(sbom_path)
            if result.sbom is not None:
                self._record_sbom(bundle, result.sbom, result.artifact, source_path=relative_path)
            if result.artifact is None:
                # `metadata.component` is optional in CycloneDX and routinely omitted by
                # container and OS-package scanners. Skipping the whole document dropped
                # every component it declared, so the dependency inventory silently
                # shrank and the application scored better than reality. Keep the
                # inventory; only the artifact and its edges are unavailable.
                bundle.issues.append(
                    ValidationIssue(
                        level="warning",
                        code="sbom-no-metadata-component",
                        message=(
                            "CycloneDX document declares no metadata.component, so its "
                            "components cannot be tied to an artifact; the "
                            f"{len(result.dependencies)} component(s) are still ingested."
                        ),
                        source_path=relative_path,
                        entity_id=result.sbom.id if result.sbom is not None else None,
                    )
                )
                for dep in result.dependencies:
                    if dep.id not in seen_dep_ids:
                        bundle.dependencies.append(dep)
                        seen_dep_ids.add(dep.id)
                for vuln in result.vulnerabilities:
                    if vuln.id not in seen_vuln_ids:
                        bundle.vulnerabilities.append(vuln)
                        seen_vuln_ids.add(vuln.id)
                continue
            bundle.artifacts.append(result.artifact)
            for dep in result.dependencies:
                if dep.id not in seen_dep_ids:
                    bundle.dependencies.append(dep)
                    seen_dep_ids.add(dep.id)
                bundle.relationships.append(
                    make_edge(
                        RelationshipType.ARTIFACT_HAS_DEPENDENCY,
                        result.artifact.id,
                        dep.id,
                        observed_at=self._now,
                        provenance=dep.provenance,
                    )
                )
                # Tie the dependency directly to every repository that belongs
                # to the application the SBOM came from.
                for repo_id in app_id_to_repo_ids.get(result.artifact.application_id, []):
                    bundle.relationships.append(
                        make_edge(
                            RelationshipType.REPO_HAS_DEPENDENCY,
                            repo_id,
                            dep.id,
                            observed_at=self._now,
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
                        make_edge(
                            RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
                            dep_id,
                            vuln_id,
                            observed_at=self._now,
                            provenance=result.vulnerabilities[0].provenance,
                        )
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
            if result.sbom is not None:
                self._record_sbom(
                    bundle,
                    result.sbom,
                    result.artifact,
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
                    make_edge(
                        RelationshipType.ARTIFACT_HAS_DEPENDENCY,
                        result.artifact.id,
                        dep.id,
                        observed_at=self._now,
                        provenance=dep.provenance,
                    )
                )
                for repo_id in app_id_to_repo_ids.get(result.artifact.application_id or "", []):
                    bundle.relationships.append(
                        make_edge(
                            RelationshipType.REPO_HAS_DEPENDENCY,
                            repo_id,
                            dep.id,
                            observed_at=self._now,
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
        for dep in bundle.dependencies:
            dep_lookup[f"dep:{dep.ecosystem.lower()}:{dep.package_name}@{dep.version}"] = dep.id

        for osv_path in layout.osv_files():
            result = parse_osv(
                osv_path,
                ingested_at=self._now,
                source_path=layout.relative(osv_path),
            )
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
                        make_edge(
                            RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
                            dep_id,
                            vuln_id,
                            observed_at=self._now,
                            provenance=provenance,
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
                            make_edge(
                                RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
                                dep_id,
                                vid,
                                observed_at=self._now,
                                provenance=provenance,
                            )
                        )
                _logger.info(
                    "scanner_ingested",
                    tool=tool,
                    findings=len(result.findings),
                    vulnerabilities=len(result.vulnerabilities),
                )

    def _load_vex(self, layout: WorkspaceLayout, bundle: ParsedBundle) -> None:
        for vex_path in layout.vex_files():
            statements = parse_vex(
                vex_path,
                ingested_at=self._now,
                source_path=layout.relative(vex_path),
            )
            bundle.vex_statements.extend(statements)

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


__all__ = ["WorkspaceLoader"]
