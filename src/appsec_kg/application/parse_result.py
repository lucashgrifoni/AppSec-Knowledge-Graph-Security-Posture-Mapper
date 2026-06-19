"""Containers that parsers / services fill when reading a workspace."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from appsec_kg.domain.entities import (
    Application,
    Artifact,
    Control,
    Dependency,
    EnvironmentEntity,
    Evidence,
    ExceptionRecord,
    Exposure,
    Finding,
    Owner,
    Pipeline,
    Policy,
    Release,
    Repository,
    Sbom,
    Service,
    ThreatModel,
    VexStatement,
    Vulnerability,
)
from appsec_kg.domain.relationships import Relationship

IssueLevel = Literal["error", "warning", "info"]


@dataclass
class ValidationIssue:
    level: IssueLevel
    code: str
    message: str
    source_path: str | None = None
    entity_id: str | None = None

    def format_line(self) -> str:
        location = f"{self.source_path}: " if self.source_path else ""
        entity = f" [{self.entity_id}]" if self.entity_id else ""
        return f"{self.level.upper():8} {self.code} {location}{self.message}{entity}"


@dataclass
class ParsedBundle:
    """Aggregates every entity / edge / validation issue emitted by parsers."""

    owners: list[Owner] = field(default_factory=list)
    applications: list[Application] = field(default_factory=list)
    repositories: list[Repository] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    pipelines: list[Pipeline] = field(default_factory=list)
    artifacts: list[Artifact] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    controls: list[Control] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    exceptions: list[ExceptionRecord] = field(default_factory=list)
    releases: list[Release] = field(default_factory=list)
    evidence: list[Evidence] = field(default_factory=list)
    threat_models: list[ThreatModel] = field(default_factory=list)
    environments: list[EnvironmentEntity] = field(default_factory=list)
    exposures: list[Exposure] = field(default_factory=list)
    vex_statements: list[VexStatement] = field(default_factory=list)
    sbom_documents: list[Sbom] = field(default_factory=list)
    relationships: list[Relationship] = field(default_factory=list)
    issues: list[ValidationIssue] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        return {
            "owners": len(self.owners),
            "applications": len(self.applications),
            "repositories": len(self.repositories),
            "services": len(self.services),
            "pipelines": len(self.pipelines),
            "artifacts": len(self.artifacts),
            "dependencies": len(self.dependencies),
            "vulnerabilities": len(self.vulnerabilities),
            "findings": len(self.findings),
            "controls": len(self.controls),
            "policies": len(self.policies),
            "exceptions": len(self.exceptions),
            "releases": len(self.releases),
            "evidence": len(self.evidence),
            "threat_models": len(self.threat_models),
            "environments": len(self.environments),
            "exposures": len(self.exposures),
            "vex_statements": len(self.vex_statements),
            "sbom_documents": len(self.sbom_documents),
            "relationships": len(self.relationships),
        }

    def has_errors(self) -> bool:
        return any(issue.level == "error" for issue in self.issues)

    def replace_vulnerability(self, updated: Vulnerability) -> bool:
        """Replace an existing :class:`Vulnerability` in-place by id.

        Returns ``True`` if a replacement happened, ``False`` otherwise. Used by
        enrichment steps (EPSS, KEV, VEX) that derive new fields without
        re-running the parser.
        """
        for idx, existing in enumerate(self.vulnerabilities):
            if existing.id == updated.id:
                self.vulnerabilities[idx] = updated
                return True
        return False
