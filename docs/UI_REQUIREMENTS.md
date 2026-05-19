# UI Requirements (future)

The MVP is deliberately CLI-first, but the `graph.json` and score outputs are stable enough that a UI can be built on top **without refactoring the core**. This document captures what a useful UI should show, which data it needs, and how it maps to the existing contracts.

## Stable data contracts

The UI consumes three artefacts, all produced by the current CLI:

1. `graph.json` (from `appsec-kg ingest <workspace> --out build/graph.json`)
   ```jsonc
   {
     "schema_version": "1.1.0",
     "domain_schema_version": "1.1.0",
     "generator": {"name": "appsec-kg", "version": "0.3.0"},
     "generated_at": "2026-04-24T12:34:56Z",
     "metadata": {
       "workspace_root": "/abs/path/to/workspace",
       "counts": { "applications": 3, "repositories": 5, ... },
       "issues": [ {"level": "warning", "code": "repo-no-owner", ...} ]
     },
     "nodes": [ { "id": "app:payments-api", "kind": "application", ... } ],
     "edges": [ { "id": "app_has_repository:...", "type": "app_has_repository", ... } ]
   }
   ```
2. `scores.json` (from `appsec-kg score build/graph.json --format json`)
3. Per-query JSON (from `appsec-kg query build/graph.json <name> --format json`)

Every node and edge carries `provenance`; every score factor carries `rule_id`, `description`, `impact`, `related_entity_id` and `evidence`. The UI must never invent a signal that is not traceable back to these fields.

## Screens

### 1. Overview (portfolio dashboard)
- Per-application card: name, criticality, exposure, score, grade.
- KPI row: total apps, open critical findings, critical internet-facing deps, releases with evidence gaps, applications without TM, expired exceptions.
- **Data:** `nodes[kind=application]`, scores from `scores.json`, and the top-line query results.

### 2. Application detail
- Score breakdown (base + applied bonus + penalty = score), with every factor listed as an expandable row.
- Linked repositories, services, pipelines, releases (latest).
- Open findings table with filters on severity, tool and status.
- Vulnerable dependencies with CVE / severity / shared-with-apps.
- Exceptions table (active vs expired).
- Provenance panel listing source files with "Open in VS Code / GitHub" links.
- **Data:** `graph.json` neighborhood traversal from the application node.

### 3. Graph explorer
- Interactive typed graph, filterable by node kind and edge type.
- Drill-down from any node into the application detail.
- Shortest-path finder between two nodes (e.g. owner -> vulnerability).
- **Data:** `graph.json` directly; render with Cytoscape / Sigma / D3.

### 4. Query runner
- Picker for the query catalog with description and severity badge.
- Results table with column sort, search, CSV/Markdown export.
- **Data:** per-query JSON; falls back to running `QueryService.run` via the future FastAPI service.

### 5. Score explanation
- Full rule trace: every positive and negative factor with its evidence and the cap it hit (if any).
- Side-by-side comparison of two applications.
- **Data:** `scores.json`.

## Filtering dimensions (shared across screens)

- Team / owner (from `nodes[kind=owner]`).
- Environment (`dev`, `staging`, `production`, `sandbox`).
- Exposure (`internal`, `internet_facing`, `partner`, `air_gapped`).
- Severity (`info`, `low`, `medium`, `high`, `critical`).
- Criticality (`low`, `medium`, `high`, `tier_zero`).
- Control family (`SAST`, `SCA`, `Secrets`, `ThreatModel`, `DAST`).

## UX criteria

- Every claim in the UI must link to a source file path (from `provenance.source_path`).
- The score is shown **with** its rule trace - never a bare number.
- Empty states describe which missing file or signal would populate the view.
- Graph actions are reversible: filtering cannot hide a node's detail panel.

## Example payloads

### Overview KPI payload (derived in the frontend from the shipped JSONs)

```json
{
  "applications": 3,
  "open_critical_findings": 1,
  "internet_facing_critical_deps": 3,
  "releases_with_gaps": 2,
  "apps_without_threat_model": 2,
  "expired_exceptions": 1,
  "average_score": 68.0,
  "grade_distribution": {"A": 0, "B": 1, "C": 2, "D": 0, "F": 0}
}
```

### Application detail payload

```json
{
  "application": {"id": "app:payments-api", "name": "Payments API", "criticality": "high", "exposure": "internet_facing"},
  "score": {"score": 63, "grade": "C", "positive_factors": [...], "negative_factors": [...]},
  "repositories": [{"id": "repo:payments-api", "owner_id": "owner:payments-team", "default_branch": "main"}],
  "findings": [{"id": "finding:sarif:semgrep:0:0", "severity": "critical", "status": "open", ...}],
  "dependencies": [{"id": "dep:pkg:maven/org.example.log/log4j-compat@2.14.1", "vulnerabilities": ["vuln:CVE-2021-44999"]}]
}
```

All payload shapes map 1:1 to the current JSON outputs - there is no transformation the UI can legitimately do that bypasses the provenance.
