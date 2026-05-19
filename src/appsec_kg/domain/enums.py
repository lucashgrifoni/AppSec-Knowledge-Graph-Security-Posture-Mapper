"""Controlled vocabularies used across the domain model.

Enums are declared as :class:`enum.StrEnum` so they serialize transparently to
JSON/YAML and stay stable across schema revisions.
"""

from __future__ import annotations

from enum import StrEnum


class Severity(StrEnum):
    """Severity of a finding or vulnerability. Ordered from lowest to highest."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Criticality(StrEnum):
    """Business criticality of an application or service."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    TIER_ZERO = "tier_zero"


class Environment(StrEnum):
    """Deployment environment of an application or pipeline run."""

    DEV = "dev"
    STAGING = "staging"
    PRODUCTION = "production"
    SANDBOX = "sandbox"
    QA = "qa"
    DR = "dr"


class ExposureType(StrEnum):
    """Where a workload is reachable from."""

    INTERNAL = "internal"
    INTERNET_FACING = "internet_facing"
    PARTNER = "partner"
    AIR_GAPPED = "air_gapped"
    VPN_ONLY = "vpn_only"
    PRIVATE_LINK = "private_link"


class FindingStatus(StrEnum):
    """Lifecycle state of a finding."""

    OPEN = "open"
    TRIAGED = "triaged"
    IN_PROGRESS = "in_progress"
    RESOLVED = "resolved"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"


class ExceptionStatus(StrEnum):
    """Lifecycle state of a security exception record."""

    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


class ConfidenceLevel(StrEnum):
    """Confidence we have on a piece of data or a derived relationship."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class RelationshipType(StrEnum):
    """Edge labels in the knowledge graph."""

    OWNS = "owns"
    APP_HAS_REPOSITORY = "app_has_repository"
    APP_HAS_SERVICE = "app_has_service"
    REPO_HAS_PIPELINE = "repo_has_pipeline"
    PIPELINE_PRODUCES_ARTIFACT = "pipeline_produces_artifact"
    PIPELINE_HAS_EVIDENCE = "pipeline_has_evidence"
    ARTIFACT_HAS_DEPENDENCY = "artifact_has_dependency"
    REPO_HAS_DEPENDENCY = "repo_has_dependency"
    DEPENDENCY_HAS_VULNERABILITY = "dependency_has_vulnerability"
    APP_HAS_FINDING = "app_has_finding"
    REPO_HAS_FINDING = "repo_has_finding"
    PIPELINE_HAS_FINDING = "pipeline_has_finding"
    FINDING_MITIGATED_BY_CONTROL = "finding_mitigated_by_control"
    CONTROL_COVERS_APP = "control_covers_app"
    CONTROL_ENFORCES_POLICY = "control_enforces_policy"
    EXCEPTION_COVERS_FINDING = "exception_covers_finding"
    EXCEPTION_COVERS_CONTROL = "exception_covers_control"
    APP_HAS_THREAT_MODEL = "app_has_threat_model"
    APP_HAS_EXPOSURE = "app_has_exposure"
    SERVICE_HAS_EXPOSURE = "service_has_exposure"
    APP_DEPLOYED_IN_ENVIRONMENT = "app_deployed_in_environment"
    RELEASE_OF_APP = "release_of_app"
    RELEASE_HAS_EVIDENCE = "release_has_evidence"
    VEX_AFFECTS_VULNERABILITY = "vex_affects_vulnerability"
    VEX_AFFECTS_FINDING = "vex_affects_finding"
    SBOM_DESCRIBES_ARTIFACT = "sbom_describes_artifact"
    SBOM_HAS_DEPENDENCY = "sbom_has_dependency"
    IMAGE_HAS_LAYER = "image_has_layer"
    IMAGE_STORED_IN_REGISTRY = "image_stored_in_registry"
    IMAGE_HAS_SBOM = "image_has_sbom"
    ARTIFACT_HAS_ATTESTATION = "artifact_has_attestation"
    ATTESTATION_FOR_PIPELINE = "attestation_for_pipeline"
    ADVISORY_AFFECTS_VULNERABILITY = "advisory_affects_vulnerability"
    EXPLOIT_FOR_VULNERABILITY = "exploit_for_vulnerability"


class EntityKind(StrEnum):
    """Discriminator used on every domain entity."""

    APPLICATION = "application"
    REPOSITORY = "repository"
    SERVICE = "service"
    PIPELINE = "pipeline"
    ARTIFACT = "artifact"
    DEPENDENCY = "dependency"
    VULNERABILITY = "vulnerability"
    FINDING = "finding"
    OWNER = "owner"
    CONTROL = "control"
    POLICY = "policy"
    EXCEPTION = "exception"
    RELEASE = "release"
    EVIDENCE = "evidence"
    THREAT_MODEL = "threat_model"
    ENVIRONMENT = "environment"
    EXPOSURE = "exposure"
    VEX = "vex"
    SBOM = "sbom"
    IMAGE = "image"
    LAYER = "layer"
    REGISTRY = "registry"
    ATTESTATION = "attestation"
    ADVISORY = "advisory"
    EXPLOIT = "exploit"


class VexState(StrEnum):
    """VEX statement state (CycloneDX VEX 1.5 / OpenVEX)."""

    NOT_AFFECTED = "not_affected"
    AFFECTED = "affected"
    FIXED = "fixed"
    UNDER_INVESTIGATION = "under_investigation"


class VexJustification(StrEnum):
    """Why a product is `not_affected` (CycloneDX VEX / OpenVEX justification codes)."""

    COMPONENT_NOT_PRESENT = "component_not_present"
    VULNERABLE_CODE_NOT_PRESENT = "vulnerable_code_not_present"
    VULNERABLE_CODE_NOT_IN_EXECUTE_PATH = "vulnerable_code_not_in_execute_path"
    VULNERABLE_CODE_CANNOT_BE_CONTROLLED_BY_ADVERSARY = (
        "vulnerable_code_cannot_be_controlled_by_adversary"
    )
    INLINE_MITIGATIONS_ALREADY_EXIST = "inline_mitigations_already_exist"


class ReachabilityState(StrEnum):
    """Whether vulnerable code is actually reachable from an application's entry points.

    Populated by reachability analysis (Semgrep Supply Chain, CodeQL paths, etc.).
    Defaults to ``UNKNOWN`` when no analysis has run.
    """

    UNKNOWN = "unknown"
    REACHABLE = "reachable"
    NOT_REACHABLE = "not_reachable"


class SsvcDecision(StrEnum):
    """SSVC (CERT/CC Stakeholder-Specific Vulnerability Categorization) decision values.

    See https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc.
    """

    TRACK = "track"
    TRACK_STAR = "track*"
    ATTEND = "attend"
    ACT = "act"


class ComplianceFramework(StrEnum):
    """Common compliance and security control frameworks used in posture mapping."""

    OWASP_ASVS = "owasp_asvs"
    OWASP_API = "owasp_api"
    OWASP_MASVS = "owasp_masvs"
    OWASP_LLM = "owasp_llm"
    NIST_800_53 = "nist_800_53"
    NIST_SSDF = "nist_ssdf"
    NIST_CSF = "nist_csf"
    ISO_27001 = "iso_27001"
    SOC_2 = "soc_2"
    PCI_DSS = "pci_dss"
    CIS_CONTROLS = "cis_controls"
    SLSA = "slsa"
