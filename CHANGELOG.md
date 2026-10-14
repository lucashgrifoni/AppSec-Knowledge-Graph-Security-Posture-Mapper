# Changelog

All notable changes to `appsec-kg` are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to semantic versioning.

## [Unreleased]

### Added
- OpenWiki repository guide with source references, local setup instructions, and documented boundaries for ingestion, queries, and posture scoring.
- **`Sbom` entities are now emitted** during ingest: the CycloneDX and SPDX parsers each produce one `Sbom` node per document (`sbom_format`, `spec_version`, `document_digest` as a `sha256:` of the file, `component_count`), linked to its `Artifact` via `SBOM_DESCRIBES_ARTIFACT`. Previously the supply-chain entity kinds were modeled but never populated; `Sbom` is now real (the remaining supply-chain kinds stay modeled-only, documented as such in `docs/DATA_MODEL.md`).
- **Grouped posture scoring**: `appsec-kg score --by owner|environment|exposure|criticality` aggregates per-application scores into one row per group (app count, worst grade, average/min/max score, sorted worst-first), in `table`, `json` or `markdown`. `--by application` (default) is unchanged. New `GroupedScore` model and `scoring_service.group_scores`. Apps with several environments contribute to each; apps with no owner/environment fall into an explicit `(unassigned)` bucket.
- Property-based tests (`hypothesis`) for the scoring algebra (`tests/unit/test_scoring_properties.py`): pin invariants for score clamping to `[0, 100]`, the bonus cap, `apply_capped_penalty` never crossing its cap, and grade monotonicity. New dev dependency `hypothesis`. This is the regression net before any change to the scoring core.

## [0.4.0] - 2026-06-17

**Stabilization / maintenance-freeze release.** Closes the 0.3.0 cycle with the `IngestService` split (`P0-09b`) plus a quality and documentation pass. No new user-facing features; the CLI surface, graph contract and scoring behaviour are unchanged from 0.3.0.

### Changed
- **P0-09b** Completed the `IngestService` split started in 0.2.0. New `application/workspace_loader.py` owns every `_load_*` method; new `application/relationship_deriver.py` owns every `_derive_*`/`_link_*` method. `IngestService` is now a thin orchestrator that runs `load -> enrich (EPSS/KEV/OpenCRE) -> derive -> validate`. New `domain.relationships.make_edge` helper centralises edge construction. Zero behavior change: `graph.json` is byte-identical to the pre-split output when `now` is pinned (verified against `examples/demo-workspace`).
- Bumped the Trove `Development Status` classifier from `3 - Alpha` to `4 - Beta` to reflect the maturity of the frozen release.

### Removed
- Dead modules with no importers and 0% coverage: `application/validation_service.py`, `infrastructure/exporters/markdown_exporter.py`, `infrastructure/exporters/json_exporter.py`. Markdown rendering lives in `report_service`/the CLI and JSON output is the verbatim `graph.json` written by `graph_service`; behaviour is unchanged (full suite green after removal).

### Added
- Unit tests for `domain/config.py` (`tests/unit/test_config.py`): the `AppSecKgConfig` schema and `load_config` loader are now covered (previously 0%).

### Fixed
- Documentation accuracy: corrected stale counts to match the code — 25 entity kinds, 34 relationship types, 18 `SCR-*` scoring rules, and the real test total — across `README.md`, `docs/DATA_MODEL.md` and `docs/ARCHITECTURE.md`. Reformatted three files that had drifted from `ruff format` (`ingest_service.py`, `domain/relationships.py`, `tests/integration/test_workspace_loader.py`) so the CI `ruff format --check` gate is clean.
- Honesty fix: `docs/SCORING_MODEL.md` and the `config.py` docstring previously implied scoring weights could be overridden via `appsec-kg.config.yaml`. The schema and loader (`AppSecKgConfig`, `load_config`) are implemented and validated, but applying them to the scorer at runtime is **not yet wired in** — this is now documented as backlog instead of implied as working.

## [0.3.0] - 2026-05-19

### Added (P1 batch, 18 items in cenario completo)
- **P1-21 enums**: `ReachabilityState`, `SsvcDecision`, `ComplianceFramework`; expanded `Environment` (qa, dr) and `ExposureType` (vpn_only, private_link).
- **P1-19 coverage gate**: CI now fails when total coverage drops below 80% (`pytest --cov-fail-under=80`). Added `tests/integration/test_cli_smoke.py` covering every CLI command.
- **P1-15 pre-commit hooks**: `.pre-commit-config.yaml` wires ruff, gitleaks, file-hygiene hooks, plus a local hook that regenerates JSON Schemas when domain modules change.
- **P1-14 Dependabot**: `.github/dependabot.yml` for `pip` and `github-actions` on a weekly schedule.
- **P1-13 self-scan**: `.github/workflows/codeql.yml` runs CodeQL `security-and-quality` queries on push/PR/weekly.
- **P1-12 self-SBOM**: `.github/workflows/release-sbom.yml` generates `appsec-kg.cyclonedx.json` and attaches it to every GitHub Release.
- **P1-04 CVSS numerico**: `cvss_base`, `cvss_vector`, `cvss_version` on both `Vulnerability` and `Finding`. SARIF/OSV/Trivy/Grype/Dependabot parsers now populate them when source emits a numeric base score.
- **P1-02 SPDX parser**: `infrastructure/parsers/spdx_parser.py` reads SPDX 2.3 and 3.0 JSON SBOMs from `sbom/*.spdx.json`, correlating packages via purl or `ecosystem:name@version`.
- **P1-01 scanner parsers**: native ingestion for Trivy JSON (`*.trivy.json`), Grype JSON (`*.grype.json`), gitleaks JSON (`*.gitleaks.json`), and GitHub Dependabot alerts JSON (`*.dependabot.json`). Each parser emits `Vulnerability` + `Finding` entities and wires `DEPENDENCY_HAS_VULNERABILITY` when the package matches an SBOM-known dependency.
- **P1-07 external config**: `appsec-kg.config.yaml` validated by `domain/config.py` (Pydantic `extra="forbid"`). Carries scoring weights, caps, bonuses, EPSS thresholds, required control families per criticality. Loading is opt-in; defaults preserve current behaviour.
- **P1-08 supply chain entities**: new `EntityKind` values `SBOM`, `IMAGE`, `LAYER`, `REGISTRY`, `ATTESTATION`, `ADVISORY`, `EXPLOIT` with matching Pydantic models. New relationship types `SBOM_DESCRIBES_ARTIFACT`, `IMAGE_HAS_LAYER`, `IMAGE_STORED_IN_REGISTRY`, `IMAGE_HAS_SBOM`, `ARTIFACT_HAS_ATTESTATION`, `ATTESTATION_FOR_PIPELINE`, `ADVISORY_AFFECTS_VULNERABILITY`, `EXPLOIT_FOR_VULNERABILITY`.
- **P1-05 plugin entry points**: `appsec_kg.plugins` discovers third-party parsers (`appsec_kg.parsers`), queries (`appsec_kg.queries`), and scoring rules (`appsec_kg.scoring_rules`) via Python `entry_points`. Built-ins remain hardcoded for predictability; plugin failures are logged but never fatal.
- **P1-09 extended query catalog (9 new)**: `top-blast-radius-dependencies`, `secrets-active-in-default-branch`, `iac-misconfig-in-internet-facing`, `pipelines-without-slsa-attestation`, `controls-without-evidence`, `coverage-by-team`, `applications-with-stale-threat-model`, `exceptions-without-approver`, `releases-shipped-with-expired-controls`.
- **P1-16 `appsec-kg explain` (killer feature)**: drill-down over a single entity showing payload, inbound/outbound edges, and, for applications, every `ScoreFactor` with evidence. Outputs Markdown or JSON.
- **P1-10 HTML report**: `appsec-kg report --format html` writes a self-contained `report.html` with sortable tables (inline CSS+JS, no external assets).
- **P1-11 SVG badge**: `appsec-kg badge graph.json --out badge.svg` produces a Shields-style flat badge from the worst grade across applications, ready to paste into a README.
- **P1-20 OpenCRE integration (major differentiator)**: `Control` gains `cre_id` and `framework_mappings`; new `appsec-kg ingest --opencre-cache <path>` crosswalks controls to ASVS, NIST 800-53, ISO 27001 and other frameworks via an offline OpenCRE snapshot.
- **P1-18 snapshot tests**: `tests/integration/test_snapshots.py` pins the Markdown report and the full CSV bundle to golden fixtures under `tests/fixtures/golden/`. Volatile timestamps are stripped for comparison.

### Adiados para 0.4.0
- **P1-03** SSVC decision tree - vocabulario CISA/CERT muito especifico; entra depois de OpenCRE estabilizar.
- **P1-06** Backend pluggable (NetworkX + SQLite) - L (2-3 semanas); melhor entregar junto com a API FastAPI (P2-01).
- **P1-17** Property-based tests com `hypothesis` - polish interno; nao bloqueia release.

## [0.2.0] - 2026-05-19

### Added
- OSS governance files: `LICENSE` (MIT), `SECURITY.md` (responsible disclosure), `CODEOWNERS`, `CONTRIBUTING.md`.
- GitHub issue templates (`bug_report`, `feature_request`, `security_issue`) and PR template under `.github/`.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running pytest with coverage, ruff lint/format, and smoke ingest of the demo workspace on Python 3.12 and 3.13.
- Unified error hierarchy under `appsec_kg.errors`: `AppSecKgError` parent with `WorkspaceError`, `ParseError`, `IngestError`, `QueryError`, `UnknownQueryError`, `ScoringError`, `ExportError`, `GateError`, `DiffError`, `ValidationError`. Errors carry a stable `code` and optional `hint`. CLI commands wrap them via `cli_error_handler` and render `[CODE] message` plus exit codes mapped by error code.
- Structured logging surface under `appsec_kg.observability` (powered by `structlog`). Logs are JSON when piped and pretty when running in a TTY; `run_id` is bound automatically per CLI invocation and propagated via `contextvars`. New CLI flags `--log-format auto|console|json` and `--log-level DEBUG|INFO|WARNING|ERROR` on the root callback. `IngestService` emits a `phase_done` event with `duration_ms` for every load/derive/link step, plus `ingest_start` / `ingest_done`; `GraphService.build` emits `graph_built` with `nodes` and `edges`.
- New runtime dependency: `structlog>=24.1.0`. New dev dependency: `jsonschema>=4.21.0`.
- Stable `fingerprint`, `first_seen_at`, `last_seen_at` fields on `Finding`. SARIF parser now reuses `partialFingerprints.primaryLocationLineHash` / `contextRegionHash` (SARIF 2.1.0 §3.27) when present and falls back to a deterministic SHA-256 of `tool|rule_id|location|extra`. Finding IDs switched from `finding:sarif:{tool}:{run}:{idx}` (position-bound, unstable across runs) to `finding:{16-char-fingerprint}`, unlocking dedup, diff and baseline workflows. Bumped `SCHEMA_VERSION` to `1.1.0`.
- OSV (osv.dev) parser (`infrastructure/parsers/osv_parser.py`) that accepts single records, JSON arrays, or `{"vulns": [...]}` wrappers. Supports CVSS V3/V4 numeric scores and `database_specific.cvss`, deduplicates vulnerabilities against existing CycloneDX records via `cve_id`/`ghsa_id`, skips withdrawn entries, and emits `DEPENDENCY_HAS_VULNERABILITY` edges when a package matches an SBOM-known dependency. New workspace layout: drop OSV JSON files under `findings/osv/`. Demo workspace ships `findings/osv/osv-payments-api.json` showing correlation against `requests` and `sqlalchemy`.
- EPSS v4 enrichment. New optional fields `epss_score`, `epss_percentile`, `epss_observed_at` on `Vulnerability`; new `appsec-kg ingest --epss-feed <path>` flag that consumes the FIRST.org daily snapshot (CSV or JSON variant) and enriches matching vulnerabilities by `cve_id`. Adds `SCR-EPSS` scoring rule with capped penalty (-15 for EPSS >= 0.7, -5 for 0.3-0.7, cap -30) and `epss-prioritized-findings` query that ranks dependencies by exploit probability. Offline-only: the parser never downloads the feed.
- CISA KEV enrichment. New optional fields `kev_listed`, `kev_added_at`, `kev_short_description`, `kev_ransomware_use` on `Vulnerability`; new `appsec-kg ingest --kev-feed <path>` flag that consumes the CISA `known_exploited_vulnerabilities.json` catalog. Adds `SCR-KEV` scoring rule (-25 for internet-facing apps, -10 for internal) plus `SCR-BONUS-NO-KEV` when the catalog ran and no KEV-listed CVE is reachable. New `kev-exposed-applications` query ranks impacted apps with exposure-aware ordering. Offline-only.
- VEX (Vulnerability Exploitability eXchange) consumption. New `EntityKind.VEX` plus `VexStatement` entity and `VexState`/`VexJustification` enums. New parser supports both CycloneDX VEX 1.5 (`*.vex.json` with `vulnerabilities[].analysis`) and OpenVEX 0.x (`*.openvex.json` with `statements[]`); drop files under `vex/` in the workspace. `IngestService` loads, links via `VEX_AFFECTS_VULNERABILITY`, and applies last-wins resolution (latest `issued_at`, tie-break by issuer). `ScoringService` suppresses penalties from `SCR-003`, `SCR-004`, `SCR-EPSS`, `SCR-KEV` when a winning VEX says `not_affected` or `fixed`, and emits `SCR-BONUS-VEX` (+2). New `vex-suppressed-vulnerabilities` query for audit. Demo workspace ships `vex/payments-api.vex.json` suppressing CVE-2020-11023.
- `appsec-kg diff <base> <head>` command. Compares two `graph.json` snapshots and surfaces node additions/removals/changes, edge additions/removals, and per-application score deltas. New `DiffService` flags newly added critical/high findings and KEV-listed vulnerabilities as regressions, plus score drops of -5 or more. CLI supports `--format table|json|markdown`, `--out`, and `--fail-on never|regressions|any-change` to gate CI on regressions.
- `appsec-kg gate --policy gate.yaml` command. New `GatePolicy` Pydantic schema (`extra="forbid"`) supporting four rule types: `query_max`, `min_score`, `max_severity`, `policy_coverage_min`. `GateService` evaluates rules against a graph and produces a structured result; the CLI exits 1 on any violation. Outputs `table`, `json`, or `markdown`; optional `--sarif-out` writes a SARIF 2.1.0 file suitable for `actions/upload-sarif`. Demo policy ships at `examples/gate.demo.yaml`.
- Published JSON Schemas under `schemas/` (Draft 2020-12). Auto-generated from the Pydantic models via `scripts/generate_schemas.py`: 18 entity schemas (`Application`, `Repository`, ..., `VexStatement`, `Relationship`, `Provenance`), 9 workspace YAML input schemas, and `graph.json.schema.json`. Integration test validates every demo YAML file and the generated graph against the schemas, and the CI workflow now fails when schemas drift from the source models.

### Changed
- Refactored the capped-penalty logic in `ScoringService` into a reusable `PenaltyAccumulator` + `apply_capped_penalty` helper in `domain.scoring`. Behavior is unchanged (golden snapshot test in `tests/integration/test_scoring_golden.py`) but the four sites that used the original ad-hoc pattern (`SCR-001`, `SCR-002`, `SCR-003`, `SCR-004`, `SCR-008`) are now consistent and unit-testable.
- Extracted the non-fatal cross-reference checks from `IngestService` into a dedicated `IntegrityValidator` in `application.integrity_validator`. Same behaviour, but `IngestService` is ~200 lines smaller and each integrity rule lives in a single place that can be unit-tested independently.

### Known limitations
- **P0-09 partially delivered**: `WorkspaceLoader` and `RelationshipDeriver` deferred to 0.4.0 (tracked under `P0-09b`). Only `IntegrityValidator` was extracted in 0.2.0; the broader split happens after the 0.3.0 feature work lands.
- **P0-05 fingerprint**: implementacao usa `partialFingerprints.primaryLocationLineHash`/`contextRegionHash` quando o SARIF traz, fallback SHA-256 (`tool|rule_id|location|extra`). O `dataflow_hash` mencionado na proposta original nao foi implementado - aceitavel ate haver suporte real de reachability.

## [0.1.0] - 2026-04-24

### Added
- Typer CLI with `version`, `init`, `validate`, `ingest`, `list-queries`, `query`, `score`, `report`, `export` commands.
- Pydantic domain model for applications, repositories, services, pipelines, artifacts, dependencies, vulnerabilities, findings, owners, controls, policies, exception records, releases, evidence, threat models, environments and exposures.
- Parsers for catalog YAML, SARIF 2.1.0, CycloneDX 1.5, pipelines, controls, releases.
- Deterministic NetworkX-backed graph with JSON export carrying `schema_version`, `generated_at`, `generator`, `metadata`, `nodes`, `edges`.
- Ten pre-packaged queries with four output formats (`table`, `json`, `markdown`, `csv`).
- Explainable scoring engine (`SCR-001` through `SCR-010` plus `SCR-BONUS-*` rules) per application.
- Markdown posture report and CSV bundle exporter.
- Synthetic but realistic demo workspace at `examples/demo-workspace/` covering all queries, score rules and release-readiness scenarios.
- Unit + integration test suite run with `pytest`; lint + format enforced with `ruff`.
