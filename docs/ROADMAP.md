# Roadmap

Tracks delivered and planned milestones. This file is the source of truth for the backlog.

> **Status (2026-08-05): development resumed, selectively.** The maintenance freeze declared with `v0.4.0` (2026-06-17) held for one day; work restarted on 2026-06-18 under a scope gate that only admits changes reinforcing the core idea (offline correlation, explainable score, DevSecOps integration). Items pulled out of the frozen backlog since then are listed under *Unreleased* below and live on `main` **untagged**. Everything still listed as frozen remains recorded and prioritised, but is **not under active development** and carries no committed timelines.

## Unreleased (on `main`, no tag yet)

- [x] **P1-17** Property-based tests with `hypothesis`: the scoring algebra, parser robustness (every parser entry point and the `graph.json` loader, fed mutated real documents, arbitrary documents and bytes, and explicit adversarial inputs: nesting past the recursion limit, integers over 4300 digits, unpaired surrogate escapes, CSV fields over the csv limit; each file is accepted or refused with an `AppSecKgError`) and scoring determinism with a pinned `now`, under reproducible `dev`/`ci` profiles.
- [x] **P2-05** *(partial)* `score --by owner|environment|exposure|criticality`. The `--by release` dimension from the original scope is **not** implemented and stays in the backlog below.
- [x] `Sbom` entities emitted during ingest from CycloneDX and SPDX documents (first supply-chain entity kind to be actually populated).
- [x] GitHub Actions bumped to the v6 majors on 2026-06-17 (`09ab5b4`).
- [x] CLI output-integrity fixes: `--format json` on stdout is now valid JSON, the gate/diff tables keep their `[rule_type]` markers, and `--out` no longer doubles carriage returns in CSV. See `CHANGELOG.md`.

## v0.1.0 - MVP (shipped 2026-04-24)

- [x] Typer CLI: `version`, `init`, `validate`, `ingest`, `list-queries`, `query`, `score`, `report`, `export`.
- [x] Pydantic domain model (17 entity kinds; provenance required everywhere).
- [x] Parsers: catalog YAML, SARIF 2.1.0, CycloneDX 1.5, pipelines, controls, releases.
- [x] Deterministic NetworkX-backed graph with JSON export.
- [x] 10 pre-packaged queries with 4 output formats.
- [x] Explainable scoring engine (`SCR-001..010` + bonus rules).
- [x] Markdown report and CSV bundle exporter.
- [x] Demo workspace at `examples/demo-workspace/`.

## v0.2.0 - Data reality + DevSecOps integration (shipped 2026-05-19)

- [x] **P0-01** EPSS v4 enrichment + `SCR-EPSS` + `epss-prioritized-findings`.
- [x] **P0-02** CISA KEV enrichment + `SCR-KEV` + `kev-exposed-applications`.
- [x] **P0-03** VEX consumption (CycloneDX VEX 1.5 + OpenVEX) + suppression + `SCR-BONUS-VEX` + `vex-suppressed-vulnerabilities`.
- [x] **P0-04** OSV parser (osv.dev).
- [x] **P0-05** Stable `Finding.fingerprint` + `first_seen_at`/`last_seen_at`.
- [x] **P0-06** `appsec-kg diff` (graph delta, regression detection, `--fail-on`).
- [x] **P0-07** `appsec-kg gate --policy gate.yaml` (`query_max`, `min_score`, `max_severity`, `policy_coverage_min`, SARIF output).
- [x] **P0-08** `PenaltyAccumulator` + `apply_capped_penalty` refactor.
- [x] **P0-09** `IntegrityValidator` extracted (partial split; `WorkspaceLoader`/`RelationshipDeriver` deferred to `P0-09b` in 0.4.0).
- [x] **P0-10** Structured logging via `structlog` (`run_id`, `phase_done`, `--log-format`, `--log-level`).
- [x] **P0-11** Unified `AppSecKgError` hierarchy with stable codes and CLI handler.
- [x] **P0-12** OSS governance files (LICENSE, SECURITY.md, CODEOWNERS, CONTRIBUTING.md, issue/PR templates).
- [x] **P0-13** GitHub Actions CI workflow.
- [x] **P0-14** JSON Schemas (Draft 2020-12) generated from Pydantic.

## v0.3.0 - Coverage + extensibility + supply chain (shipped 2026-05-19)

- [x] **P1-01** Native scanner parsers (Trivy, Grype, gitleaks, GitHub Dependabot alerts).
- [x] **P1-02** SPDX 2.3 / 3.0 SBOM parser.
- [x] **P1-04** CVSS numeric on `Vulnerability` and `Finding`.
- [x] **P1-05** Plugin architecture via `entry_points` (parsers, queries, scoring rules).
- [x] **P1-07** External config (`appsec-kg.config.yaml` validated by Pydantic).
- [x] **P1-08** Supply chain entities (`Sbom`, `Image`, `Layer`, `Registry`, `Attestation`, `Advisory`, `Exploit`).
- [x] **P1-09** 9 new queries (blast radius, secrets, IaC, SLSA, controls without evidence, coverage by team, stale TM, exceptions without approver, releases with expired controls).
- [x] **P1-10** Self-contained HTML report (`report --format html`).
- [x] **P1-11** SVG posture badge (`appsec-kg badge`).
- [x] **P1-12** Self-SBOM workflow on every GitHub Release.
- [x] **P1-13** CodeQL self-scan workflow.
- [x] **P1-14** Dependabot for `pip` and `github-actions`.
- [x] **P1-15** Pre-commit hooks (ruff, gitleaks, hygiene).
- [x] **P1-16** `appsec-kg explain <entity_id>` (killer feature - drill-down with score factors).
- [x] **P1-18** Snapshot tests for Markdown report + CSV bundle.
- [x] **P1-19** Coverage gate (`--cov-fail-under=80`).
- [x] **P1-20** OpenCRE integration (`Control.cre_id`, `framework_mappings`, `--opencre-cache`).
- [x] **P1-21** Expanded enums (`ReachabilityState`, `SsvcDecision`, `ComplianceFramework`, `Environment`, `ExposureType`).

## v0.4.0 - Stabilization / maintenance freeze (shipped 2026-06-17)

Close-out release: the architectural split (`P0-09b`) plus a quality and documentation pass. **No new user-facing features** — the CLI surface, graph contract and scoring behaviour are identical to 0.3.0. After this tag the project enters a deliberate maintenance freeze.

- [x] **P0-09b** Completed the `IngestService` split (`WorkspaceLoader`, `RelationshipDeriver`, `make_edge` helper).
- [x] Removed dead modules (`validation_service`, `markdown_exporter`, `json_exporter`); added `config.py` tests; corrected documentation counts (25 entities / 34 relationships / 18 `SCR-*` rules); cleared `ruff format` drift; documented that the `appsec-kg.config.yaml` override is not yet wired into the scorer.

## Frozen backlog (recorded, not under active development)

The items below were scoped and prioritised but are **intentionally not being built**. They are preserved here so a future maintainer can resume them. None are commitments and none have timelines.

### Was planned for 0.4.0 ("equilibrado" scenario)

- [ ] **P2-04** Reachability analysis via Semgrep Supply Chain (ingest third-party results only — building an analysis engine is out of scope).
- [ ] **P2-05** *(remainder)* Score `--by release`. The other dimensions shipped; see *Unreleased* above.
- [ ] **P2-10** Runs history (SQLite-backed persistence between runs).
- [ ] **P2-11** Baseline-aware gate (`appsec-kg baseline set` + `gate --against-baseline`).
- [ ] **P2-06** SLSA L2/L3 release flow with `slsa-framework/slsa-github-generator` + cosign + Rekor.
- [ ] **P2-07** `appsec-kg verify` (schema + cosign signature check).
- [ ] **P2-08** DefectDojo import (interop, fill-in).

### Platform (was 1.0.0-rc)

- [ ] **P2-01** FastAPI service exposing `graph.json` + queries + score + OpenAPI schema.
- [ ] **P2-02** Neo4j adapter behind `GraphBackend`.
- [ ] **P2-03** React + TypeScript UI (posture dashboard, graph explorer, app detail).
- [ ] **P2-06** SLSA L2/L3 release flow with `slsa-framework/slsa-github-generator` + cosign + Rekor.
- [ ] **P2-07** `appsec-kg verify` (schema + cosign signature check).
- [ ] **P2-08** DefectDojo import (interop).
- [ ] **P2-09** Cartography import (interop).
- [ ] **P2-12** Mutation testing with `mutmut` for the scoring core.

### AI assist + integrations (was 1.x)

- [ ] **P3-01..P3-08** GenAI explain mode, remediation agent, real-time GitHub connector, SAMM auto-assessment, 3D graph viz, Cursor plugin, advisor mode, i18n.

See [`CHANGELOG.md`](../CHANGELOG.md) for delivered detail.
