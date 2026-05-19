# Data Model

This document describes the entities, relationships, enums and provenance rules used by the AppSec Knowledge Graph. The goal is that anyone who reads the graph (humans, tests, exporters, a future UI) can interpret every node and edge the same way.

## Base entity

Every entity in the graph inherits from `Entity` and carries:

| Field | Type | Notes |
| --- | --- | --- |
| `id` | `str` | Canonical identifier, no spaces, stable across runs. |
| `kind` | `EntityKind` | Discriminator used to reconstruct the subtype. |
| `name` | `str` | Human-readable label. |
| `description` | `str?` | Optional long-form description. |
| `schema_version` | `str` | Bumped on breaking changes. |
| `observed_at` | `datetime` | When the source reported this entity. |
| `confidence` | `ConfidenceLevel` | `low` / `medium` / `high`. Default `high`. |
| `status` | `str?` | Subtype-specific lifecycle state. |
| `labels` | `dict[str,str]` | Free-form tags (team, cost-center, compliance tag). |
| `provenance` | `Provenance` | Mandatory. See below. |

### Provenance

| Field | Purpose |
| --- | --- |
| `source` | Short id, e.g. `catalog.applications.yaml`, `sarif`, `cyclonedx`. |
| `source_path` | Relative path inside the workspace, if available. |
| `ingested_at` | Wall-clock time the parser ran. |
| `parser` | Name of the parser/adapter. |
| `parser_version` | Version of that parser. |

Provenance is required so that reports, exports and future UI can trace every claim back to a file.

## Entity catalog

| Kind | Purpose |
| --- | --- |
| `application` | Business-aligned unit of software. Has criticality, exposure, environments. |
| `repository` | Source repository (git). Optionally linked to an application and an owner. |
| `service` | Deployable running instance of an application. Has environment + exposure. |
| `pipeline` | Build/deploy pipeline for a repository. Carries `has_sbom`, `has_code_scanning`, `has_secret_scanning`. |
| `artifact` | Build output (container image, wheel, jar, binary). |
| `dependency` | Third-party component (purl, version, ecosystem). |
| `vulnerability` | CVE / GHSA with severity, CWE list and summary. |
| `finding` | A single issue raised by a scanner (tool, rule, severity, status). |
| `owner` | Team that owns the asset; carries a team name and contact. |
| `control` | Security control (SAST, SCA, Secrets, DAST, ThreatModel…). |
| `policy` | Policy framework entry (ISO27001, SOC2, OWASP-SAMM…). |
| `exception` | Risk acceptance / waiver with expiry. |
| `release` | Application release with version, date and evidence list. |
| `evidence` | Reference to an attached evidence artefact (sbom, pentest, threat model). |
| `threat_model` | Application-level threat model (methodology, last review). |
| `environment` | Environment node (dev / staging / production / sandbox), optionally with region. |
| `exposure` | Exposure record for an app or service (internal / internet_facing / partner / air_gapped). |

## Relationship catalog

All edges are typed (`RelationshipType`) and carry provenance too. Current edges:

| Edge | From -> To |
| --- | --- |
| `owns` | `Owner -> {Application, Repository, Service}` |
| `app_has_repository` | `Application -> Repository` |
| `app_has_service` | `Application -> Service` |
| `repo_has_pipeline` | `Repository -> Pipeline` |
| `pipeline_produces_artifact` | `Pipeline -> Artifact` |
| `pipeline_has_evidence` | `Pipeline -> Evidence` |
| `artifact_has_dependency` | `Artifact -> Dependency` |
| `repo_has_dependency` | `Repository -> Dependency` |
| `dependency_has_vulnerability` | `Dependency -> Vulnerability` |
| `app_has_finding` | `Application -> Finding` |
| `repo_has_finding` | `Repository -> Finding` |
| `pipeline_has_finding` | `Pipeline -> Finding` |
| `finding_mitigated_by_control` | `Finding -> Control` |
| `control_covers_app` | `Control -> Application` |
| `control_enforces_policy` | `Control -> Policy` |
| `exception_covers_finding` | `Exception -> Finding` |
| `exception_covers_control` | `Exception -> Control` |
| `app_has_threat_model` | `Application -> ThreatModel` |
| `app_has_exposure` | `Application -> Exposure` |
| `service_has_exposure` | `Service -> Exposure` |
| `app_deployed_in_environment` | `Application -> Environment` |
| `release_of_app` | `Release -> Application` |
| `release_has_evidence` | `Release -> Evidence` |

## Enums

- `Severity`: `info < low < medium < high < critical`
- `Criticality`: `low`, `medium`, `high`, `tier_zero`
- `Environment`: `dev`, `staging`, `production`, `sandbox`
- `ExposureType`: `internal`, `internet_facing`, `partner`, `air_gapped`
- `FindingStatus`: `open`, `triaged`, `in_progress`, `resolved`, `accepted_risk`, `false_positive`
- `ExceptionStatus`: `active`, `expired`, `revoked`
- `ConfidenceLevel`: `low`, `medium`, `high`

## Design rules

- Every entity has `provenance` - no synthetic nodes without a traceable source.
- Relationship ids are deterministic (`{type}:{source}->{target}`) so ingest is idempotent.
- Enums use `str` values so JSON/YAML serialization stays human-readable.
- Entities reject unknown fields (`extra="forbid"`) so schema drift is noisy rather than silent.
