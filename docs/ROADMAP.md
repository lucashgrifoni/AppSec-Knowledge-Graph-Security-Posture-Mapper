# Roadmap

Tracks delivered and planned milestones. This file is the source of truth for the backlog.

> **Status (2026-12-09):** active development toward a CLI-first `1.0.0`. The maintenance freeze declared with `v0.4.0` (2026-06-17) ended the next day; `0.5.0` is a hardening release. The bar for `1.0.0` is at the end of this file. A UI, an HTTP API, a graph database backend and multi-tenancy are not part of it.

## v0.5.0 - Hardening (December 2026)

- [x] **P1-17** Property-based tests with `hypothesis`: the scoring algebra, parser robustness (every parser entry point and the `graph.json` loader, fed mutated real documents, arbitrary documents and bytes, and explicit adversarial inputs: nesting past the recursion limit, integers over 4300 digits, unpaired surrogate escapes, CSV fields over the csv limit; each file is accepted or refused with an `AppSecKgError`) and scoring determinism with a pinned `now`, under reproducible `dev`/`ci` profiles.
- [x] **P2-05** *(partial)* `score --by owner|environment|exposure|criticality`. `--by release`, `--by business_unit` and a `team` dimension are still open (below).
- [x] `Sbom` entities emitted during ingest from CycloneDX and SPDX documents (the first supply-chain entity kind actually populated).
- [x] Fail-closed CI gate: an empty graph, a rule-less policy, an unknown `filter` key or a rule with nothing to evaluate exits 3 instead of passing; `max_severity` and `policy_coverage_min` are tested; the SARIF output carries a location per result.
- [x] Malformed input of any kind (workspace files and `graph.json`) is a `PARSE_ERROR` with exit 2, never a traceback; YAML aliases and oversized files are refused.
- [x] `diff --fail-on regressions` catches in-place regressions (a vulnerability newly in KEV, a reopened finding, a severity increase).
- [x] Trivy, Grype, gitleaks and Dependabot findings link to an application or repository through `findings/sources.yaml` and count toward the score.
- [x] Score semantics: `false_positive` findings carry no risk, `accepted_risk` needs an active exception, and a VEX statement applies only to the product and component it names.
- [x] Every file the CLI writes goes through one output guard (never overwrites an input graph, exit 2 on a bad target); status notices go to stderr.
- [x] CI: Python 3.12 / 3.13 / 3.14 and Windows, a minimum-dependency job, `pip-audit`, the gate and diff exit codes in the smoke flow; the release SBOM is built from a clean virtualenv in a read-only job.

See the `[0.5.0]` section of [`CHANGELOG.md`](../CHANGELOG.md) for detail and the breaking changes.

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
- [x] **P1-08** *(partial)* Supply chain entities (`Sbom`, `Image`, `Layer`, `Registry`, `Attestation`, `Advisory`, `Exploit`) modeled and schema-published. Only `Sbom` is emitted by a built-in parser (since 0.5.0); the rest is in the open backlog.
- [x] **P1-09** 9 new queries (blast radius, secrets, IaC, SLSA, controls without evidence, coverage by team, stale TM, exceptions without approver, releases with expired controls).
- [x] **P1-10** Self-contained HTML report (`report --format html`).
- [x] **P1-11** SVG posture badge (`appsec-kg badge`).
- [x] **P1-12** Self-SBOM workflow on every GitHub Release.
- [x] **P1-13** CodeQL workflow (`.github/workflows/codeql.yml`). Its upload needs GitHub code scanning enabled for the repository.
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

## Open backlog

Scoped and prioritised; no committed dates. Items are picked up one release at a time.

### Prioritisation

- [ ] Wire `appsec-kg.config.yaml` into the scorer (the schema is validated today, but the weights are still built in). Default configuration must keep every golden output byte-identical.
- [ ] **P1-03** SSVC decisions from facts already in the graph: the CISA BOD 26-04 remediation-deadline table and the CISA "Track / Track* / Attend / Act" levels, with exploitation, automatable and technical-impact inputs ingested offline from the CISA Vulnrichment ADP data.
- [ ] SBOM quality check against the CISA *2026 Minimum Elements for a Software Bill of Materials* (v2.1): present, declared unknown, or missing, per document and per component.
- [ ] **P2-05** *(remainder)* `score --by business_unit` and a `team` dimension.
- [ ] Record the EPSS `model_version` of each snapshot; accept the EU KEV catalogue; accept CycloneDX 1.6 and 1.7 fixtures.

### History and trend

- [ ] **P2-10** Runs history (SQLite-backed persistence between runs).
- [ ] **P2-11** Baseline-aware gate (`appsec-kg baseline set` + `gate --against-baseline`).
- [ ] Likely Exploited Vulnerabilities (NIST CSWP 41, a proposed metric) computed from dated EPSS snapshots the user supplies, 30-day steps.
- [ ] **P2-05** *(remainder)* `score --by release`, using the runs history.
- [ ] Cross-tool finding de-duplication with a correlation key kept separate from `Finding.fingerprint`. It also resolves the known double count of a scanner CVE that attaches to an SBOM dependency (see [`SCORING_MODEL.md`](SCORING_MODEL.md)).

### Sources and supply chain

- [ ] CSAF 2.0 VEX documents (read CSAF 2.1 tolerantly).
- [ ] VEX quality check against the CISA minimum requirements for VEX.
- [ ] **P2-04** Reachability from Semgrep Supply Chain output (ingest third-party results only; building an analysis engine is out of scope).
- [ ] **P1-08** *(remainder)* Emit `Attestation`, `Image` and `Layer` from real inputs (in-toto / cosign attestations, Trivy image scans). Until then the `pipelines-without-slsa-attestation` query has no data to work on (see [`QUERY_CATALOG.md`](QUERY_CATALOG.md)).
- [ ] Parse CVSS 4.0 vectors into their metrics (low priority: the `Automatable` metric is rarely populated upstream).

### 1.0.0 - stable CLI

- [ ] A written compatibility policy for the CLI exit codes, the `graph.json` schema, query columns and the SARIF output, with deprecation rules.
- [ ] Wheel and sdist attached to each GitHub Release, and publication to PyPI through trusted publishing.
- [ ] **P2-06** SLSA provenance and signing for release artifacts.
- [ ] **P2-07** `appsec-kg verify` (schema and signature check).
- [ ] **P2-08** DefectDojo import (interop, optional).

### Parked (not planned)

- **P2-01** FastAPI service, **P2-02** Neo4j adapter, **P2-03** React UI, **P2-13** OpenTelemetry tracing, **P2-14** multi-tenancy, **P2-09** Cartography import, **P2-12** mutation testing, **P3-01..P3-08** (GenAI explain mode, remediation agent, real-time GitHub connector, SAMM auto-assessment, 3D graph view, editor plugin, advisor mode, i18n).
- Out of scope: a built-in SAST/SCA/reachability engine, and a ticketing or remediation workflow.

See [`CHANGELOG.md`](../CHANGELOG.md) for delivered detail.
