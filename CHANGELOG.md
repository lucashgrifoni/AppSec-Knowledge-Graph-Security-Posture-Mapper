# Changelog

All notable changes to `appsec-kg` are documented in this file. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project adheres to semantic versioning.

## [Unreleased]

### Added
- **`Sbom` entities are now emitted** during ingest: the CycloneDX and SPDX parsers each produce one `Sbom` node per document (`sbom_format`, `spec_version`, `document_digest` as a `sha256:` of the file, `component_count`), linked to its `Artifact` via `SBOM_DESCRIBES_ARTIFACT`. Previously the supply-chain entity kinds were modeled but never populated; `Sbom` is now real (the remaining supply-chain kinds stay modeled-only, documented as such in `docs/DATA_MODEL.md`).
- **Grouped posture scoring**: `appsec-kg score --by owner|environment|exposure|criticality` aggregates per-application scores into one row per group (app count, worst grade, average/min/max score, sorted worst-first), in `table`, `json` or `markdown`. `--by application` (default) is unchanged. New `GroupedScore` model and `scoring_service.group_scores`. Apps with several environments contribute to each; apps with no owner/environment fall into an explicit `(unassigned)` bucket.
- Property-based tests (`hypothesis`) for the scoring algebra (`tests/unit/test_scoring_properties.py`): pin invariants for score clamping to `[0, 100]`, the bonus cap, `apply_capped_penalty` never crossing its cap, and grade monotonicity. New dev dependency `hypothesis`. This is the regression net before any change to the scoring core.
- `appsec-kg gate --allow-empty-graph`: opt back into a vacuous pass when the graph legitimately has no entities.
- `tests/integration/test_scoring_golden_enriched.py` + `tests/fixtures/golden/posture-scores-enriched.json`: a golden snapshot for the **EPSS/KEV-enriched** score breakdown. The existing golden pins only the plain ingest, so the configuration the README Quickstart tells every user to run — the one where `SCR-EPSS`, `SCR-KEV` and `SCR-BONUS-NO-KEV` decide the grade — had no value-level regression net. A second test asserts the enrichment actually changes the outcome, so the snapshot cannot pass by silently doing nothing.
- `tests/integration/test_sbom_ingest_integrity.py`: 6 regression tests over SBOM ingestion — inventory preservation without `metadata.component`, id derivation from the document, two SBOMs surviving side by side, `artifact_id` agreeing with the edge, and the first real SPDX coverage (the demo workspace ships no SPDX file, so the existing assertion `sbom_format in {"cyclonedx", "spdx"}` could never fail on the SPDX branch). All 6 fail against the previous behaviour.
- `tests/integration/test_cli_failure_contract.py`: 31 regression test cases (19 test functions, several parametrized) pinning the fail-closed gate, the parse-error contract for malformed graphs, and the `--out` guards. 29 of the 31 fail against the previous behaviour; the two that pass are the guards asserting an ordinary gate violation still exits 1 and that valid `--log-level` values are still accepted.
- `tests/integration/test_cli_output_integrity.py`: 23 regression test cases (7 test functions, parametrized) over the CLI output layer. They assert that stdout is byte-identical to what `--out` writes, that every `--format json` payload parses, that the gate table keeps its `[rule_type]` markers, that CSV terminators stay single-CRLF, and that status notices stay off stdout. All 23 fail against the pre-fix renderer.

### Changed (breaking)

These change the CLI contract that CI pipelines script against. They are why the next release is `0.5.0` and not a patch.

| Situation | Before | Now |
| --- | --- | --- |
| Gate policy missing, invalid or unreadable (`GATE_ERROR`) | exit 3 | exit **2** (configuration error) |
| Gate on a graph with no entities, or a policy with no rules | exit 0 (vacuous pass) | exit **3** (`GATE_NOT_EVALUATED`); `--allow-empty-graph` restores the pass |
| `diff --fail-on <invalid>` | exit 1 ("regression detected") | exit **2** (usage error) |
| `explain` on an unknown entity id | exit 1 ("violation") | exit **2** (`ENTITY_NOT_FOUND`) |
| Malformed `graph.json` (truncated, non-JSON, wrong shape) | traceback, exit 1 | `PARSE_ERROR`, exit **2** |
| `--out` together with `--format table` (`score`, `query`) | exit 0, nothing written | exit **2**, rejected with a hint |
| `--out` pointing at an input graph or a directory | overwrote the graph / raw `PermissionError` | exit **2** (`INVALID_OUTPUT_PATH`) |
| Status notices (`graph written`, `wrote ...`, CSV file list) | stdout | **stderr**, so stdout carries only the payload |

`GateService.evaluate()` now raises `GateNotEvaluatedError` on an empty graph or rule-less policy unless called with `allow_empty=True` — a library-level change for anyone embedding the service.

### Changed
- CI now also runs the suite on `windows-latest`. Windows is a documented first-class install target with failure modes Linux cannot reproduce — the CSV newline corruption fixed below shipped precisely because nothing ever ran there.

### Security
- `softprops/action-gh-release` is now pinned by commit SHA (`3d0d9888…`, v3.0.2) instead of the mutable `@v3` tag. It is the only non-GitHub-owned action in the repo and it runs in the one workflow holding `contents: write`, so repointing the upstream tag — the standard supply-chain attack on tag-pinned actions — would have reached a token that can write repository contents and releases.
- Dropped `pull-requests: write` from the CI workflow. No step used it, and it handed a PR-writable `GITHUB_TOKEN` to every step, including `pip install -e ".[dev]"`, which executes third-party setup code from PyPI.

### Fixed
- **`--out` was accepted and then silently ignored with `--format table`.** `appsec-kg score graph.json --by owner --out posture.md` exited 0 and produced nothing, so a scheduled report or CI job published a stale or missing artifact with no signal. `query` behaved the same way. The combination is now rejected with an actionable message.
- **`--fail-on <typo>` on `diff` exited 1** — the code that means "regression detected" — so a slip like `--fail-on regression` (singular) reported a regression that never happened. It is now a usage error (exit 2), matching how `--format` and `--by` already classify a bad enum value.
- **`--log-level` accepted anything.** The value resolved through `getattr(logging, value.upper(), INFO)`: common typos silently downgraded to INFO (so `--log-level DEBGU` quietly produced no debug output), while a name that happens to exist on the module — `BASIC_FORMAT` — returned a format string and crashed `setLevel` with a raw traceback. It is now validated like `--log-format`, and the level lookup uses an explicit map.
- `report --help` advertised `markdown` as the only format, hiding the self-contained HTML report that `docs/CLI_USAGE.md` and `README.md` both document.
- `score --by` output now carries `group_key` alongside the display `group`. Two owners can share a name and names change on rename, so consumers had no stable id to join grouped posture back onto.
- An `owner_id` that resolves to no `Owner` used to become its own group labelled with the raw id — inventing a team nobody can page in an ownership heatmap while the genuine `(unassigned)` bucket looked smaller than it is. It is now labelled `(unresolved: <id>)`.
- **A CycloneDX SBOM without `metadata.component` lost its entire inventory.** `metadata.component` is optional in the spec and is routinely omitted by container and OS-package scanners; ingest skipped such a document whole, so none of its components entered the graph. Every SCA-derived rule (`SCR-003`, `SCR-004`, `SCR-EPSS`, `SCR-KEV`) then saw an empty inventory for that scope and the application **scored better than reality**, with no validation issue raised. Components and vulnerabilities are now ingested regardless; only the `Artifact` and its edges are skipped, and ingest raises a `sbom-no-metadata-component` warning naming the file and the component count.
- **Two SBOM documents describing the same component collapsed into one node.** The `Sbom` id was keyed on `metadata.component`, so ingesting an SBOM per release, per build or per environment kept only the first while `graph.json` metadata still counted every file — the artifact asserted coverage the graph did not have. Ids are now derived from the file name (`sbom:cyclonedx:<file>`, `sbom:spdx:<file>`), and a genuine id collision raises a `sbom-duplicate-id` warning instead of dropping the document silently. The SPDX id also carried a doubled segment (`sbom:spdx:spdx:<stem>`) when `documentNamespace` was absent. **Note:** `Sbom` ids change shape, but `Sbom` emission is itself unreleased, so no tagged version is affected.
- `Sbom.artifact_id` is now populated. The field is published in the JSON Schema, so consumers read it directly rather than traversing edges; it was `None` on every `Sbom` ever emitted, which silently lost the SBOM-to-artifact association and made the exported graph disagree with its own edges.
- **The CI gate failed open.** A `graph.json` with no entities satisfied every rule vacuously, so `gate` printed green checkmarks and exited 0 — any condition that emptied the graph (a failed artifact download, a wrong workspace path, a partial checkout, a mis-set `--out`) silently turned a blocking merge gate green. A policy declaring no rules did the same. `gate` now refuses to render a verdict it cannot support and exits **3** (`GATE_NOT_EVALUATED`); `--allow-empty-graph` opts back in when an empty graph is expected.
- **A malformed `graph.json` crashed with a raw traceback and the wrong exit code.** Truncated JSON, a non-JSON file, or valid JSON of the wrong shape (`[]`, `"str"`, `{}`) reached the graph loader unchecked and surfaced as `JSONDecodeError`/`AttributeError` with exit 1 — the code CI reads as "regression detected". `GraphService` now shape-checks the payload and raises `PARSE_ERROR` with exit 2, matching the documented contract.
- **`--out` could destroy the graph it was reading.** `appsec-kg query ./build/graph.json <q> --out ./build/graph.json` overwrote the input with the query result, exited 0 and printed `wrote ...`. Payload writes now refuse a target that resolves to an input graph, and reject a directory target with an actionable message instead of a bare `PermissionError`.
- **Exit codes contradicted `docs/CLI_USAGE.md`.** Gate configuration errors exited 3 while the table said 3 was unused; `explain` on an unknown entity id exited 1, the code that means "gate violated". Gate policy problems are now 2 (configuration error), unknown entity ids are 2, and 3 has a real documented meaning: the gate ran but could not evaluate anything.
- Gate policy validation errors rendered the raw pydantic `errors()` list — a Python repr carrying library-internal taxonomy and version-pinned URLs. They are now one readable `field: message (got value)` line per problem. Two error hints pointed at `docs/GATE_POLICY.md`, which does not exist; they now point at `docs/CLI_USAGE.md` and `examples/gate.demo.yaml`.
- **`--format json` on stdout was not valid JSON.** Machine-readable payloads were printed through `rich.Console.print`, which word-wraps at the console width; the wrap injected raw newlines *inside* JSON string values. `score`, `query`, `explain`, `gate` and `diff` were all affected, so the `--format json | jq` pipeline documented in `README.md` could not work. Payloads now go to stdout verbatim through `_emit`, as UTF-8, bypassing the console renderer.
- **The gate and diff tables silently dropped their rule markers.** `rich.Console.print` also parses `[...]` as console markup, so `render_gate_table`'s `[query_max]` / `[min_score]` and `render_diff_table`'s `[kind]` prefixes were deleted from stdout — output written with `--out` kept them, so the two disagreed. Same `_emit` fix.
- **`--out` wrote CSV with doubled carriage returns on Windows.** `Path.write_text` opens in text mode, so the `\r\n` terminators the `csv` module emits became `\r\r\n`. Payload writes now go through `_write_payload`, which opens with `newline=""` — `--out` and stdout are byte-identical on every platform.
- These three defects survived the existing smoke tests because those tests only asserted `exit_code == 0` and never parsed or compared the output.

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
