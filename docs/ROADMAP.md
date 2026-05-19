# Roadmap

## P0 - MVP (shipped)

- [x] Typer CLI installed via editable package (`appsec-kg`)
- [x] Pydantic domain model with provenance and `extra="forbid"`
- [x] Parsers: catalog YAML, SARIF 2.1.0, CycloneDX 1.5, pipelines, controls, releases
- [x] Workspace validation with error / warning / info issues
- [x] NetworkX-backed graph + `graph.json` export (`schema_version`, `generated_at`, `metadata`, `nodes`, `edges`)
- [x] Query catalog with 10 pre-packaged queries
- [x] Explainable posture score per application (rules `SCR-001..SCR-010` and bonuses)
- [x] Markdown posture report + CSV bundle + per-query CSVs
- [x] Pytest and ruff wired end-to-end, deterministic fixtures

## P1 - Next

- [ ] SQLite persistence for graph snapshots and historical posture.
- [ ] Optional Neo4j adapter behind the existing `SecurityGraph` interface (Docker Compose recipe).
- [ ] Data-quality report (freshness, coverage, orphaned nodes).
- [ ] SPDX SBOM support alongside CycloneDX.
- [ ] Parameterized queries (e.g. `--application app:payments-api`, `--severity critical`).
- [ ] Evidence freshness policy (reject release readiness if SAST report is older than N days).
- [ ] Static HTML report (single file, embeds CSV charts).

## P2 - Platform

- [ ] FastAPI service that serves `graph.json` + score + queries over HTTP.
- [ ] React UI for dashboard / app-detail / graph explorer (see `docs/UI_REQUIREMENTS.md`).
- [ ] GitHub connector to fetch catalog, workflows, SARIF uploads and Dependabot alerts.
- [ ] Incremental import + diff between runs (show regressions since last report).
- [ ] Baseline of acceptable risk and CI quality gate (`appsec-kg gate --baseline`).
