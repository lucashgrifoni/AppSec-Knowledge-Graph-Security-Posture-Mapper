# Architecture

The codebase follows a **clean-architecture / ports-and-adapters** shape so the risk model can outlive its current CLI and graph backend.

```text
src/appsec_kg/
├── domain/                  # Pydantic entities, enums, scoring algebra, query catalog, gate policy, config
│   ├── entities.py          # 25 entity kinds + Provenance + ENTITY_KIND_TO_CLASS
│   ├── enums.py             # Severity, Criticality, RelationshipType, EntityKind, VexState, ...
│   ├── relationships.py     # Relationship model + make_relationship_id helper
│   ├── scoring.py           # ScoreFactor, ApplicationScore, PenaltyAccumulator, apply_capped_penalty
│   ├── query_definitions.py # QUERY_CATALOG (22 queries), QueryDefinition, QueryRunner
│   ├── gate_policy.py       # GatePolicy + GateRule (Pydantic, extra="forbid")
│   └── config.py            # AppSecKgConfig schema + load_config (validated; runtime wiring is backlog)
├── application/             # Orchestrators (services). Pure Python, no IO except through ports.
│   ├── ingest_service.py    # Thin orchestrator: load -> enrich (EPSS/KEV/OpenCRE) -> derive -> validate
│   ├── workspace_loader.py  # WorkspaceLoader: every _load_* method (P0-09b)
│   ├── relationship_deriver.py # RelationshipDeriver: every _derive_*/_link_* method (P0-09b)
│   ├── workspace.py         # WorkspaceLayout (filesystem topology)
│   ├── parse_result.py      # ParsedBundle (intermediate container)
│   ├── graph_service.py     # build/load/export SecurityGraph (JSON)
│   ├── query_service.py     # Resolve + run queries from catalog (built-ins + plugins)
│   ├── scoring_service.py   # Apply rules in deterministic order; plugin rules at the end
│   ├── report_service.py    # Markdown report
│   ├── integrity_validator.py # Non-fatal cross-reference checks (extracted in 0.2.0)
│   ├── diff_service.py      # Compare two graphs (nodes, edges, scores; regression detection)
│   ├── gate_service.py      # Evaluate GatePolicy against a graph
│   └── explain_service.py   # Drill-down over a single entity
├── infrastructure/          # IO adapters. Anything that touches the filesystem or external formats.
│   ├── parsers/             # catalog, cyclonedx, sarif, pipeline, controls, releases,
│   │                        # osv, vex, kev, epss, spdx, opencre, scanner_parsers (trivy/grype/gitleaks/dependabot)
│   ├── graph/               # networkx_graph.py - SecurityGraph (in-memory KG)
│   └── exporters/           # csv_exporter, html_exporter, badge_exporter
├── presentation/
│   └── cli.py               # Typer entrypoint, single error handler, log config
├── errors.py                # AppSecKgError hierarchy with stable codes (WORKSPACE_NOT_FOUND, ...)
├── observability/           # structlog setup, run_id contextvars, get_logger()
└── plugins.py               # entry_points discovery for third-party parsers/queries/scoring rules
```

## Dependency direction (one-way)

```
presentation -> application -> domain
                            -> infrastructure -> domain
```

`domain` knows nothing about IO. `application` orchestrates the pipeline using only domain types plus parsers/exporters imported from `infrastructure`. `presentation` is the only place that constructs `IngestService`, `QueryService`, etc.

## Ingest pipeline (post 0.3.0)

```text
IngestService.ingest(workspace)
  -> WorkspaceLayout                                                # filesystem topology
  -> [load catalog, pipelines, sarif, sboms (CycloneDX), spdx,
       osv, vex, controls, releases, scanner outputs]               # parsers under infrastructure/parsers
  -> [enrich_epss?, enrich_kev?, enrich_opencre?]                   # optional enrichments
  -> derive relationships                                           # 34 RelationshipType edges
  -> IntegrityValidator.validate                                    # non-fatal cross-reference checks
  -> bundle.relationships.sort(by id)                               # deterministic ordering
```

`P0-09b` (0.4.0) finished the SRP split: every `_load_*` method now lives in `WorkspaceLoader` and every `_derive_*`/`_link_*` method in `RelationshipDeriver`, leaving `IngestService` a thin orchestrator. `IntegrityValidator` was already extracted in 0.2.0.

## Enrichment overlay

Enrichment never mutates parser output in place. Each enrichment step:

1. Loads the offline snapshot (`EPSS CSV/JSON`, `KEV JSON`, `OpenCRE JSON`).
2. Walks the bundle, looks up each `Vulnerability` (or `Control` for OpenCRE) by external id.
3. Replaces matched entities with `model_copy(update=...)` so Pydantic invariants stay intact.

VEX is different - it is a **separate entity** (`VexStatement`) linked via `VEX_AFFECTS_VULNERABILITY`. The scorer reads, per application and dependency, the latest statement that applies to them (its product and component, see `docs/SCORING_MODEL.md`) and suppresses penalties accordingly.

## Plugin discovery

`appsec_kg.plugins.discover_*` reads three setuptools entry-point groups:

- `appsec_kg.parsers` - third-party parsers callable as `parse_x(path, *, ingested_at, source_path) -> result`.
- `appsec_kg.queries` - additional `QueryDefinition`s merged into the catalog.
- `appsec_kg.scoring_rules` - callables `(graph, app, score) -> None` invoked after the built-in scorers.

Discovery is **lazy** and **isolated**: a single import failure logs a warning and continues. Built-in parsers/queries/scoring rules remain hardcoded for predictability. `ScoringService` discovers the scoring rules once, when it is created; a rule that raises is logged (`scoring_plugin_failed`) and its changes to that score are discarded, and each score lists the rules that ran in `plugins_applied` (see `docs/SCORING_MODEL.md`).

## Output adapters

Each output format is a pure function over `SecurityGraph`:

| Adapter | Format | Notes |
| --- | --- | --- |
| `html_exporter` | HTML | Self-contained file (inline CSS+JS). |
| `csv_exporter` | CSV bundle | One file per query plus entity tables. |
| `badge_exporter` | SVG | Shields-style flat badge derived from worst grade. |

Markdown (posture report and score tables) is rendered by `report_service` and the CLI; JSON output is a copy of the `graph.json` written by `graph_service`, with LF line endings.

## Schemas as a contract

`scripts/generate_schemas.py` reads the Pydantic models and writes [`schemas/*.json`](../schemas/) (Draft 2020-12). The CI workflow runs the script and `git diff --exit-code -- schemas/` so divergence between the code and the published contract fails the build.

## Observability

`appsec_kg.observability.configure(...)` wires `structlog` with timestamp + level + context-vars merging. The CLI binds a `run_id` per invocation. Every long step in `IngestService` emits a `phase_done` event with `duration_ms`, so CI can graph ingest latency without instrumenting the parsers.

## Testing strategy

- **Unit** (`tests/unit/`): parsers, scoring helpers, fingerprint, error hierarchy, OSV/EPSS/KEV/SPDX/scanner parsers.
- **Integration** (`tests/integration/`): demo workspace end-to-end, query catalog, scoring snapshots, diff/gate/explain, CLI smoke, JSON Schema validation.
- **Golden snapshots** (`tests/fixtures/golden/`): score breakdown JSON, Markdown report, full CSV bundle. Volatile timestamps stripped before comparison.
- **Coverage gate**: `pytest --cov=appsec_kg --cov-fail-under=80`.
