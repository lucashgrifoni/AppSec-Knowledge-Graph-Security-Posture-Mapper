# Changelog

All notable changes to `appsec-kg` are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to semantic versioning.

## [Unreleased]

### Added
- OSS governance files: `LICENSE` (MIT), `SECURITY.md` (responsible disclosure), `CODEOWNERS`, `CONTRIBUTING.md`.
- GitHub issue templates (`bug_report`, `feature_request`, `security_issue`) and PR template under `.github/`.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running pytest with coverage, ruff lint/format, and smoke ingest of the demo workspace on Python 3.12 and 3.13.
- Unified error hierarchy under `appsec_kg.errors`: `AppSecKgError` parent with `WorkspaceError`, `ParseError`, `IngestError`, `QueryError`, `UnknownQueryError`, `ScoringError`, `ExportError`, `GateError`, `DiffError`, `ValidationError`. Errors carry a stable `code` and optional `hint`. CLI commands wrap them via `cli_error_handler` and render `[CODE] message` plus exit codes mapped by error code.

### Changed
- Refactored the capped-penalty logic in `ScoringService` into a reusable `PenaltyAccumulator` + `apply_capped_penalty` helper in `domain.scoring`. Behavior is unchanged (golden snapshot test in `tests/integration/test_scoring_golden.py`) but the four sites that used the original ad-hoc pattern (`SCR-001`, `SCR-002`, `SCR-003`, `SCR-004`, `SCR-008`) are now consistent and unit-testable.
- Extracted the non-fatal cross-reference checks from `IngestService` into a dedicated `IntegrityValidator` in `application.integrity_validator`. Same behaviour, but `IngestService` is now ~200 lines smaller and each integrity rule lives in a single place that can be unit-tested independently.

### Added (continued)
- Structured logging surface under `appsec_kg.observability` (powered by `structlog`). Logs are JSON when piped and pretty when running in a TTY; `run_id` is bound automatically per CLI invocation and propagated via `contextvars`. New CLI flags `--log-format auto|console|json` and `--log-level DEBUG|INFO|WARNING|ERROR` on the root callback. `IngestService` emits a `phase_done` event with `duration_ms` for every load/derive/link step, plus `ingest_start` / `ingest_done`; `GraphService.build` emits `graph_built` with `nodes` and `edges`.
- New dependency: `structlog>=24.1.0`.
- Stable `fingerprint`, `first_seen_at`, `last_seen_at` fields on `Finding`. SARIF parser now reuses `partialFingerprints.primaryLocationLineHash` / `contextRegionHash` (SARIF 2.1.0 §3.27) when present and falls back to a deterministic SHA-256 of `tool|rule_id|location|extra`. Finding IDs switched from `finding:sarif:{tool}:{run}:{idx}` (position-bound, unstable across runs) to `finding:{16-char-fingerprint}`, unlocking dedup, diff and baseline workflows. Bumped `SCHEMA_VERSION` to `1.1.0`.
- OSV (osv.dev) parser (`infrastructure/parsers/osv_parser.py`) that accepts single records, JSON arrays, or `{"vulns": [...]}` wrappers. Supports CVSS V3/V4 numeric scores and `database_specific.cvss`, deduplicates vulnerabilities against existing CycloneDX records via `cve_id`/`ghsa_id`, skips withdrawn entries, and emits `DEPENDENCY_HAS_VULNERABILITY` edges when a package matches an SBOM-known dependency. New workspace layout: drop OSV JSON files under `findings/osv/`. Demo workspace ships `findings/osv/osv-payments-api.json` showing correlation against `requests` and `sqlalchemy`.
- EPSS v4 enrichment. New optional fields `epss_score`, `epss_percentile`, `epss_observed_at` on `Vulnerability`; new `appsec-kg ingest --epss-feed <path>` flag that consumes the FIRST.org daily snapshot (CSV or JSON variant) and enriches matching vulnerabilities by `cve_id`. Adds `SCR-EPSS` scoring rule with capped penalty (-15 for EPSS >= 0.7, -5 for 0.3-0.7, cap -30) and `epss-prioritized-findings` query that ranks dependencies by exploit probability. Offline-only: the parser never downloads the feed.
- CISA KEV enrichment. New optional fields `kev_listed`, `kev_added_at`, `kev_short_description`, `kev_ransomware_use` on `Vulnerability`; new `appsec-kg ingest --kev-feed <path>` flag that consumes the CISA `known_exploited_vulnerabilities.json` catalog. Adds `SCR-KEV` scoring rule (-25 for internet-facing apps, -10 for internal) plus `SCR-BONUS-NO-KEV` when the catalog ran and no KEV-listed CVE is reachable. New `kev-exposed-applications` query ranks impacted apps with exposure-aware ordering. Offline-only.
- VEX (Vulnerability Exploitability eXchange) consumption. New `EntityKind.VEX` plus `VexStatement` entity and `VexState`/`VexJustification` enums. New parser supports both CycloneDX VEX 1.5 (`*.vex.json` with `vulnerabilities[].analysis`) and OpenVEX 0.x (`*.openvex.json` with `statements[]`); drop files under `vex/` in the workspace. `IngestService` loads, links via `VEX_AFFECTS_VULNERABILITY`, and applies last-wins resolution (latest `issued_at`, tie-break by issuer). `ScoringService` suppresses penalties from `SCR-003`, `SCR-004`, `SCR-EPSS`, `SCR-KEV` when a winning VEX says `not_affected` or `fixed`, and emits `SCR-BONUS-VEX` (+2). New `vex-suppressed-vulnerabilities` query for audit. Demo workspace ships `vex/payments-api.vex.json` suppressing CVE-2020-11023.
- `appsec-kg diff <base> <head>` command. Compares two `graph.json` snapshots and surfaces node additions/removals/changes, edge additions/removals, and per-application score deltas. New `DiffService` flags newly added critical/high findings and KEV-listed vulnerabilities as regressions, plus score drops of -5 or more. CLI supports `--format table|json|markdown`, `--out`, and `--fail-on never|regressions|any-change` to gate CI on regressions.
- `appsec-kg gate --policy gate.yaml` command. New `GatePolicy` Pydantic schema (`extra="forbid"`) supporting four rule types: `query_max`, `min_score`, `max_severity`, `policy_coverage_min`. `GateService` evaluates rules against a graph and produces a structured result; the CLI exits 1 on any violation. Outputs `table`, `json`, or `markdown`; optional `--sarif-out` writes a SARIF 2.1.0 file suitable for `actions/upload-sarif`. Demo policy ships at `examples/gate.demo.yaml`.
- Published JSON Schemas under `schemas/` (Draft 2020-12). Auto-generated from the Pydantic models via `scripts/generate_schemas.py`: 18 entity schemas (`Application`, `Repository`, ..., `VexStatement`, `Relationship`, `Provenance`), 9 workspace YAML input schemas, and `graph.json.schema.json`. Integration test validates every demo YAML file and the generated graph against the schemas, and the CI workflow now fails when schemas drift from the source models.
- New dev dependency: `jsonschema>=4.21.0`.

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
