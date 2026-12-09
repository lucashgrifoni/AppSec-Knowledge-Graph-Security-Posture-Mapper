# Query Catalog

22 pre-packaged queries ship in 0.3.0. Each is deterministic, runs in memory against the loaded `graph.json`, and is covered by an integration test. Source of truth: `src/appsec_kg/domain/query_definitions.py::QUERY_CATALOG`. Validate at runtime with `appsec-kg list-queries`.

Output formats: `table` (default, Rich), `json`, `markdown`, `csv`.

The queries that list or count findings as risk (`critical-findings-without-control`, `posture-by-application`, `secrets-active-in-default-branch`, `iac-misconfig-in-internet-facing`) leave out `resolved` and `false_positive` findings, and an `accepted_risk` finding an active exception covers, the status test the score uses (see [`docs/SCORING_MODEL.md`](SCORING_MODEL.md#finding-status)).

## Originals (10) - 0.1.0

| Name | Severity | Purpose |
| --- | --- | --- |
| `repositories-without-owner` | medium | Repositories with no declared owner or with an unresolved owner reference. |
| `internet-facing-critical-dependencies` | critical | Internet-facing applications whose dependencies carry critical vulnerabilities. |
| `pipelines-without-sbom` | high | Pipelines shipping code without producing an SBOM. |
| `critical-findings-without-control` | critical | Open critical findings not covered by an active exception. |
| `apps-without-threat-model` | high | Applications with no threat model (flagged for high/tier_zero). |
| `shared-vulnerable-dependencies` | high | Vulnerable dependencies reused across multiple applications. |
| `expired-exceptions` | medium | Security exceptions that have expired or been marked expired. |
| `control-coverage` | medium | Per-application view of required vs covered control families. |
| `posture-by-application` | info | Headline posture signals per application. |
| `release-readiness-gaps` | high | Releases missing evidence required for their application's criticality. |

## 0.2.0 additions (3)

| Name | Severity | Purpose |
| --- | --- | --- |
| `kev-exposed-applications` | critical | Applications carrying CISA KEV-listed CVEs (requires `--kev-feed`). Internet-facing apps first. |
| `epss-prioritized-findings` | high | Vulnerable dependencies ranked by EPSS exploit probability >= 0.5 (requires `--epss-feed`). |
| `vex-suppressed-vulnerabilities` | medium | `not_affected`/`fixed` VEX statements that clear a vulnerability, one row per vulnerability and statement (audit view). A statement is listed only where the score applies it: it is the latest statement that applies to a dependency of some application. A statement a newer one supersedes, or that names a component or product the workspace does not have, is not listed. The rows do not show which applications and dependencies it clears. |

## 0.3.0 additions (9, P1-09)

| Name | Severity | Purpose |
| --- | --- | --- |
| `top-blast-radius-dependencies` | high | Vulnerable dependencies ranked by how many applications they reach. |
| `secrets-active-in-default-branch` | high | Open secret-scan findings on repositories' default branches (gitleaks, github-secret-scanning). `default_branch` is the linked repository's; a finding with no repository link reports empty `repository_id` and `default_branch`. |
| `iac-misconfig-in-internet-facing` | high | IaC misconfiguration findings (Checkov/tfsec/Trivy IaC/kubelinter/kics) on internet-facing applications. |
| `pipelines-without-slsa-attestation` | medium | Pipelines that produced an artifact without producing a SLSA-style attestation. **Needs plugin data:** no built-in parser emits `Attestation` entities or the `PIPELINE_PRODUCES_ARTIFACT` / `ATTESTATION_FOR_PIPELINE` edges, so with built-in ingest this query always returns 0 rows, and a `query_max` gate rule on it passes vacuously. |
| `controls-without-evidence` | medium | Enforced controls with no evidence attached to any release. |
| `coverage-by-team` | medium | Aggregated control-family coverage percentage per owner/team. |
| `applications-with-stale-threat-model` | medium | Applications whose threat model has not been reviewed in over 365 days. |
| `exceptions-without-approver` | medium | Active exceptions registered without an approver. |
| `releases-shipped-with-expired-controls` | high | Releases tied to an application that still carries an expired exception covering one of its findings. |

## Examples

```bash
# Table (default)
appsec-kg query ./build/graph.json kev-exposed-applications

# Markdown report to a file
appsec-kg query ./build/graph.json top-blast-radius-dependencies --format markdown --out blast.md

# JSON for downstream automation
appsec-kg query ./build/graph.json epss-prioritized-findings --format json | jq '.rows[] | select(.epss_score >= 0.9)'

# CSV bundle for stakeholders (all queries at once)
appsec-kg export ./build/graph.json --format csv --out ./build/csv
```

## Adding a new query

1. Implement the runner: `def _q_my_new(graph) -> list[QueryRow]`.
2. Register it in `QUERY_CATALOG` with a `QueryDefinition` (name, description, columns, severity, runner).
3. Add an integration test in `tests/integration/test_queries.py`.
4. Third-party queries can ship via `entry_points` (see `appsec_kg.plugins`).
