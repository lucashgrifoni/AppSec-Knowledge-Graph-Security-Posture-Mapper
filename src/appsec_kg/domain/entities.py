"""Typed domain entities for the AppSec Knowledge Graph.

Every entity inherits from :class:`Entity`, which carries the provenance and
schema-version fields that downstream consumers (graph store, exporters,
future UI) rely on.
"""

from __future__ import annotations

from collections.abc import Collection
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from appsec_kg.domain.enums import (
    ConfidenceLevel,
    Criticality,
    EntityKind,
    Environment,
    ExceptionStatus,
    ExposureType,
    FindingStatus,
    Severity,
    VexJustification,
    VexState,
)

SCHEMA_VERSION = "1.1.0"


class Provenance(BaseModel):
    """Where a piece of data came from.

    Every ingested entity must carry this so exports and reports remain auditable.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    source: str = Field(
        ...,
        description="Short identifier of the source (e.g. 'catalog.applications.yaml', 'sarif', 'cyclonedx').",
    )
    source_path: str | None = Field(
        default=None,
        description="Original file path inside the workspace (relative).",
    )
    ingested_at: datetime = Field(
        ...,
        description="Wall-clock time the parser emitted this entity.",
    )
    parser: str = Field(
        ...,
        description="Name of the parser/adapter that produced the entity.",
    )
    parser_version: str = Field(
        default=SCHEMA_VERSION,
        description="Version of the parser that produced the entity.",
    )


class Entity(BaseModel):
    """Base class for all domain entities."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(..., min_length=1, description="Stable canonical identifier.")
    kind: EntityKind = Field(..., description="Discriminator for the entity subtype.")
    name: str = Field(..., min_length=1, description="Human-readable name.")
    description: str | None = Field(default=None)
    schema_version: str = Field(default=SCHEMA_VERSION)
    observed_at: datetime = Field(..., description="When the source reported this entity.")
    confidence: ConfidenceLevel = Field(default=ConfidenceLevel.HIGH)
    status: str | None = Field(
        default=None,
        description="Subtype-specific lifecycle state, if any.",
    )
    labels: dict[str, str] = Field(default_factory=dict)
    provenance: Provenance

    @field_validator("id")
    @classmethod
    def _id_must_be_trimmed(cls, value: str) -> str:
        stripped = value.strip()
        if stripped != value:
            raise ValueError("id must not contain leading or trailing whitespace")
        if " " in stripped:
            raise ValueError("id must not contain spaces; use ':', '.' or '-' as separators")
        return stripped


# ---------------------------------------------------------------------------
# Organization / catalog entities
# ---------------------------------------------------------------------------


class Owner(Entity):
    kind: Literal[EntityKind.OWNER] = EntityKind.OWNER
    team: str = Field(..., description="Team name (immutable identifier for the group).")
    contact: str | None = Field(
        default=None,
        description="Primary contact channel, e.g. email or chat handle.",
    )


class Application(Entity):
    kind: Literal[EntityKind.APPLICATION] = EntityKind.APPLICATION
    criticality: Criticality = Field(default=Criticality.MEDIUM)
    owner_id: str | None = Field(default=None, description="id of an Owner entity")
    business_unit: str | None = None
    environments: list[Environment] = Field(default_factory=list)
    exposure: ExposureType = Field(default=ExposureType.INTERNAL)


class Repository(Entity):
    kind: Literal[EntityKind.REPOSITORY] = EntityKind.REPOSITORY
    url: str | None = None
    default_branch: str = Field(default="main")
    owner_id: str | None = Field(default=None, description="id of an Owner entity")
    application_id: str | None = Field(
        default=None,
        description="id of the Application this repository belongs to",
    )


class Service(Entity):
    kind: Literal[EntityKind.SERVICE] = EntityKind.SERVICE
    application_id: str
    exposure: ExposureType = Field(default=ExposureType.INTERNAL)
    environment: Environment = Field(default=Environment.PRODUCTION)


class Pipeline(Entity):
    kind: Literal[EntityKind.PIPELINE] = EntityKind.PIPELINE
    repository_id: str
    platform: str = Field(..., description="e.g. 'github-actions', 'gitlab-ci', 'jenkins'")
    has_sbom: bool = False
    has_code_scanning: bool = False
    has_secret_scanning: bool = False
    last_run_at: datetime | None = None


class Artifact(Entity):
    kind: Literal[EntityKind.ARTIFACT] = EntityKind.ARTIFACT
    pipeline_id: str | None = None
    application_id: str | None = None
    artifact_type: str = Field(..., description="e.g. 'container', 'wheel', 'jar', 'binary'")
    version: str | None = None
    digest: str | None = None


class Dependency(Entity):
    kind: Literal[EntityKind.DEPENDENCY] = EntityKind.DEPENDENCY
    package_name: str
    version: str
    ecosystem: str = Field(..., description="e.g. 'pypi', 'npm', 'maven', 'nuget'")
    purl: str | None = Field(default=None, description="Package URL, if known.")
    direct: bool = True


class Vulnerability(Entity):
    kind: Literal[EntityKind.VULNERABILITY] = EntityKind.VULNERABILITY
    cve_id: str | None = None
    ghsa_id: str | None = None
    cwe_ids: list[str] = Field(default_factory=list)
    severity: Severity
    published_at: datetime | None = None
    summary: str | None = None
    cvss_base: float | None = Field(
        default=None,
        ge=0.0,
        le=10.0,
        description="CVSS base score (3.x or 4.0), in the 0.0-10.0 range.",
    )
    cvss_vector: str | None = Field(
        default=None,
        description=("CVSS vector string, e.g. 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'."),
    )
    cvss_version: str | None = Field(
        default=None,
        description="CVSS version that produced the vector, e.g. '3.0', '3.1', '4.0'.",
    )
    epss_score: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description=(
            "EPSS v4 probability of exploitation in the next 30 days (0.0 - 1.0). "
            "Populated when the user supplies --epss-feed at ingest time."
        ),
    )
    epss_percentile: float | None = Field(
        default=None,
        ge=0.0,
        le=1.0,
        description="EPSS percentile (0.0 - 1.0) - how this CVE compares to all scored CVEs.",
    )
    epss_observed_at: datetime | None = Field(
        default=None,
        description="Timestamp of the EPSS snapshot the score was read from.",
    )
    kev_listed: bool = Field(
        default=False,
        description="True when this CVE appears in the CISA Known Exploited Vulnerabilities catalog.",
    )
    kev_added_at: datetime | None = Field(
        default=None,
        description="Date the CVE was first added to the CISA KEV catalog.",
    )
    kev_short_description: str | None = Field(
        default=None,
        description="Short description from the CISA KEV entry, if any.",
    )
    kev_ransomware_use: bool | None = Field(
        default=None,
        description="Whether CISA has observed ransomware campaign use of this CVE.",
    )

    @field_validator("epss_percentile")
    @classmethod
    def _epss_consistency(cls, value: float | None, info: Any) -> float | None:
        # If one EPSS field is set, both score and percentile should be set together.
        # This validator runs after `epss_score`; mismatched cases raise early.
        if value is None:
            return value
        if info.data.get("epss_score") is None:
            raise ValueError("epss_percentile requires epss_score to be set as well")
        return value


class Finding(Entity):
    kind: Literal[EntityKind.FINDING] = EntityKind.FINDING
    severity: Severity
    finding_status: FindingStatus = FindingStatus.OPEN
    rule_id: str | None = None
    tool: str = Field(..., description="Originating tool, e.g. 'semgrep', 'trivy', 'bandit'.")
    location: str | None = Field(
        default=None,
        description="File path or resource identifier where the finding was raised.",
    )
    fingerprint: str | None = Field(
        default=None,
        min_length=8,
        description=(
            "Stable hash that survives reordering of SARIF results, re-runs of the scanner, "
            "and trivial file moves. Used for dedup, diff and baseline."
        ),
    )
    first_seen_at: datetime | None = Field(
        default=None,
        description="First time this fingerprint was observed in the workspace.",
    )
    last_seen_at: datetime | None = Field(
        default=None,
        description="Most recent time this fingerprint was observed.",
    )
    cvss_base: float | None = Field(
        default=None,
        ge=0.0,
        le=10.0,
        description="CVSS base score (3.x/4.0), when carried by the scanner output.",
    )
    cvss_vector: str | None = Field(
        default=None,
        description="CVSS vector string, when carried by the scanner output.",
    )
    cvss_version: str | None = Field(
        default=None,
        description="CVSS version that produced the vector.",
    )
    application_id: str | None = None
    repository_id: str | None = None
    pipeline_id: str | None = None
    dependency_id: str | None = None
    vulnerability_id: str | None = None


# ---------------------------------------------------------------------------
# Controls, policies, exceptions
# ---------------------------------------------------------------------------


class Control(Entity):
    kind: Literal[EntityKind.CONTROL] = EntityKind.CONTROL
    control_family: str = Field(
        ..., description="e.g. 'SAST', 'SCA', 'Secrets', 'DAST', 'ThreatModel'"
    )
    enforced: bool = True
    policy_ids: list[str] = Field(default_factory=list)
    covers_application_ids: list[str] = Field(default_factory=list)
    cre_id: str | None = Field(
        default=None,
        description=(
            "Optional OpenCRE (Common Requirement Enumeration) identifier - opaque hash, "
            "e.g. '764-507' - that links this control to ASVS / NIST / ISO / OWASP "
            "via the OpenCRE catalog (https://opencre.org/)."
        ),
    )
    framework_mappings: dict[str, list[str]] = Field(
        default_factory=dict,
        description=(
            "Per-framework identifiers crosswalked via OpenCRE. Keys come from "
            "`ComplianceFramework` enum values; values are framework-native IDs "
            "(e.g. 'V14.2.1' for OWASP ASVS, 'SI-2' for NIST 800-53)."
        ),
    )


class Policy(Entity):
    kind: Literal[EntityKind.POLICY] = EntityKind.POLICY
    framework: str | None = Field(
        default=None, description="e.g. 'ISO27001', 'SOC2', 'OWASP-SAMM'."
    )
    required_for: list[Criticality] = Field(default_factory=list)


class ExceptionRecord(Entity):
    kind: Literal[EntityKind.EXCEPTION] = EntityKind.EXCEPTION
    exception_status: ExceptionStatus = ExceptionStatus.ACTIVE
    expires_at: datetime | None = None
    approver: str | None = None
    reason: str | None = None
    finding_ids: list[str] = Field(default_factory=list)
    control_ids: list[str] = Field(default_factory=list)

    def is_active_at(self, now: datetime) -> bool:
        """Active and not yet expired at ``now``, the only state that waives a finding."""
        return self.exception_status is ExceptionStatus.ACTIVE and (
            self.expires_at is None or self.expires_at > now
        )


# ---------------------------------------------------------------------------
# Release, evidence, threat model, environment, exposure
# ---------------------------------------------------------------------------


class Release(Entity):
    kind: Literal[EntityKind.RELEASE] = EntityKind.RELEASE
    application_id: str
    version: str
    released_at: datetime | None = None
    change_ticket: str | None = None
    evidence_ids: list[str] = Field(default_factory=list)


class Evidence(Entity):
    kind: Literal[EntityKind.EVIDENCE] = EntityKind.EVIDENCE
    evidence_type: str = Field(
        ..., description="e.g. 'sbom', 'sast-report', 'pentest', 'threat-model'"
    )
    reference: str | None = Field(default=None, description="File path or external URI.")
    collected_at: datetime | None = None


class ThreatModel(Entity):
    kind: Literal[EntityKind.THREAT_MODEL] = EntityKind.THREAT_MODEL
    application_id: str
    methodology: str = Field(default="STRIDE")
    last_reviewed_at: datetime | None = None


class EnvironmentEntity(Entity):
    kind: Literal[EntityKind.ENVIRONMENT] = EntityKind.ENVIRONMENT
    environment_type: Environment = Environment.PRODUCTION
    region: str | None = None


class Exposure(Entity):
    kind: Literal[EntityKind.EXPOSURE] = EntityKind.EXPOSURE
    exposure_type: ExposureType = ExposureType.INTERNAL
    target_id: str = Field(
        ...,
        description="id of the application or service whose exposure this describes.",
    )
    endpoint: str | None = None


class Sbom(Entity):
    """A Software Bill of Materials document attached to an artifact or image.

    The ``format`` field stores the originating spec (``cyclonedx``, ``spdx``)
    and ``digest`` is the SHA-256 of the document bytes when known.
    """

    kind: Literal[EntityKind.SBOM] = EntityKind.SBOM
    sbom_format: Literal["cyclonedx", "spdx"] = Field(..., description="Originating SBOM format.")
    spec_version: str | None = Field(default=None)
    document_digest: str | None = Field(default=None)
    artifact_id: str | None = Field(default=None)
    component_count: int | None = Field(default=None, ge=0)


class Image(Entity):
    kind: Literal[EntityKind.IMAGE] = EntityKind.IMAGE
    registry_id: str | None = Field(default=None)
    repository: str = Field(..., description="e.g. 'lucashgrifoni/payments-api'.")
    tag: str | None = Field(default=None)
    digest: str | None = Field(default=None, description="Image digest, e.g. 'sha256:...'.")


class Layer(Entity):
    kind: Literal[EntityKind.LAYER] = EntityKind.LAYER
    image_id: str
    layer_digest: str = Field(..., description="Layer SHA-256.")
    media_type: str | None = None
    size_bytes: int | None = Field(default=None, ge=0)


class Registry(Entity):
    kind: Literal[EntityKind.REGISTRY] = EntityKind.REGISTRY
    host: str = Field(..., description="e.g. 'ghcr.io', 'docker.io'.")
    is_public: bool = True


class Attestation(Entity):
    """A signed attestation about an artifact or build (SLSA, in-toto, cosign)."""

    kind: Literal[EntityKind.ATTESTATION] = EntityKind.ATTESTATION
    predicate_type: str = Field(
        ...,
        description=(
            "Predicate type URI, e.g. 'https://slsa.dev/provenance/v1' "
            "or 'https://cosign.sigstore.dev/attestation/v1'."
        ),
    )
    artifact_id: str | None = None
    issuer: str | None = None
    signature_verified: bool | None = None
    issued_at: datetime | None = None


class Advisory(Entity):
    """Security advisory linking a vulnerability to one or more sources.

    Aggregates GHSA, vendor advisories, RHSA, etc. so the graph can answer
    'what advisories cover CVE-X?' without duplicating Vulnerability rows.
    """

    kind: Literal[EntityKind.ADVISORY] = EntityKind.ADVISORY
    advisory_id: str = Field(..., description="External advisory id (GHSA, RHSA, JVNDB).")
    title: str | None = None
    source: str = Field(..., description="e.g. 'github', 'redhat', 'jvn'.")
    url: str | None = None
    affected_vulnerability_ids: list[str] = Field(default_factory=list)


class Exploit(Entity):
    """Public proof-of-exploit reference (Exploit-DB, Metasploit, public PoC)."""

    kind: Literal[EntityKind.EXPLOIT] = EntityKind.EXPLOIT
    exploit_id: str = Field(..., description="External id, e.g. 'EDB-50000'.")
    source: str = Field(..., description="e.g. 'exploit-db', 'metasploit', 'nuclei'.")
    url: str | None = None
    affected_vulnerability_ids: list[str] = Field(default_factory=list)
    weaponized: bool | None = Field(
        default=None,
        description="True when a working exploit module is known (e.g. Metasploit module).",
    )


class VexStatement(Entity):
    """A VEX (Vulnerability Exploitability eXchange) statement.

    Each statement asserts a vendor or owner conclusion about the
    exploitability of a vulnerability against a product. Backed by either
    CycloneDX VEX 1.5 (``vulnerabilities[].analysis``) or OpenVEX 0.x.
    """

    kind: Literal[EntityKind.VEX] = EntityKind.VEX
    state: VexState
    justification: VexJustification | None = None
    issuer: str = Field(..., min_length=1, description="Author of the VEX statement.")
    issued_at: datetime = Field(..., description="When the statement was issued.")
    affected_vulnerability_id: str = Field(
        ...,
        description="External vulnerability id the statement applies to (CVE/GHSA/OSV).",
    )
    affected_target_id: str | None = Field(
        default=None,
        description="Optional purl, product id, or package identifier the statement scopes to.",
    )
    product_id: str | None = Field(
        default=None,
        description=(
            "Product the statement's document is about (CycloneDX VEX: the `application_id` "
            "entry of `metadata.properties`, else `metadata.component` `bom-ref`, else its "
            "`name`). Matched against an application's id or name."
        ),
    )
    response: list[str] = Field(
        default_factory=list,
        description="Recommended/applied responses, e.g. 'workaround_available', 'will_not_fix'.",
    )
    statement_format: Literal["cyclonedx_vex", "openvex"] = Field(
        ...,
        description="Originating VEX format.",
    )

    def scoped_application(self, application_refs: Collection[str]) -> str | None:
        """The application this statement is scoped to, as one of ``application_refs``.

        ``application_refs`` holds the id and the name of every catalogued application.
        The product is ``product_id``, or ``affected_target_id`` when that names an
        application (OpenVEX ``products``). ``None`` means no catalogued product: the
        statement then applies in every application, unless :meth:`product_unmatched`.
        """
        for ref in (self.product_id, self.affected_target_id):
            if ref and ref in application_refs:
                return ref
        return None

    def product_unmatched(self, application_refs: Collection[str]) -> bool:
        """Whether the statement names a product that no catalogued application matches.

        Such a product (a purl ``bom-ref``, a bare component name, another spelling of an
        application id, a typo) is unknown here, so the statement applies to no
        application: applying it everywhere would let one product's statement clear the
        vulnerability in another. A supplier VEX whose product is the component it names
        (``product_id == affected_target_id``) does not count: it speaks about that
        component wherever it is.
        """
        return (
            self.product_id is not None
            and self.product_id != self.affected_target_id
            and self.scoped_application(application_refs) is None
        )

    def applies_to(
        self, app: Application, dep: Dependency, application_refs: Collection[str]
    ) -> bool:
        """Whether the statement speaks about ``dep`` as a component of ``app``.

        A statement scoped to a catalogued application applies there only, one whose
        product is unmatched applies nowhere, and one that names no product (or only its
        own component) applies in every application. A target that is not an application
        names the component: it must be the dependency's purl or id.
        """
        if self.product_unmatched(application_refs):
            return False
        product = self.scoped_application(application_refs)
        if product is not None and product not in (app.id, app.name):
            return False
        target = self.affected_target_id
        if target and target not in application_refs:
            return target in (dep.id, dep.purl)
        return True


ENTITY_KIND_TO_CLASS: dict[EntityKind, type[Entity]] = {
    EntityKind.APPLICATION: Application,
    EntityKind.REPOSITORY: Repository,
    EntityKind.SERVICE: Service,
    EntityKind.PIPELINE: Pipeline,
    EntityKind.ARTIFACT: Artifact,
    EntityKind.DEPENDENCY: Dependency,
    EntityKind.VULNERABILITY: Vulnerability,
    EntityKind.FINDING: Finding,
    EntityKind.OWNER: Owner,
    EntityKind.CONTROL: Control,
    EntityKind.POLICY: Policy,
    EntityKind.EXCEPTION: ExceptionRecord,
    EntityKind.RELEASE: Release,
    EntityKind.EVIDENCE: Evidence,
    EntityKind.THREAT_MODEL: ThreatModel,
    EntityKind.ENVIRONMENT: EnvironmentEntity,
    EntityKind.EXPOSURE: Exposure,
    EntityKind.VEX: VexStatement,
    EntityKind.SBOM: Sbom,
    EntityKind.IMAGE: Image,
    EntityKind.LAYER: Layer,
    EntityKind.REGISTRY: Registry,
    EntityKind.ATTESTATION: Attestation,
    EntityKind.ADVISORY: Advisory,
    EntityKind.EXPLOIT: Exploit,
}


def entity_from_dict(payload: dict[str, Any]) -> Entity:
    """Instantiate the right subclass based on the ``kind`` discriminator."""
    kind_value = payload.get("kind")
    if kind_value is None:
        raise ValueError("entity payload missing 'kind' discriminator")
    try:
        kind = EntityKind(kind_value)
    except ValueError as exc:
        raise ValueError(f"unknown entity kind: {kind_value!r}") from exc
    entity_cls = ENTITY_KIND_TO_CLASS[kind]
    return entity_cls.model_validate(payload)
