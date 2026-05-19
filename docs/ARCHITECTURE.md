# Architecture

The codebase follows a **clean-architecture / ports-and-adapters** shape so the risk model can outlive its current CLI and graph backend.

```text
+------------------------------------------------------+
| presentation (Typer CLI)                             |
|  validate / ingest / query / score / report / export |
+------------------------------------------------------+
| application (use cases, orchestration)               |
|  IngestService  - reads a workspace -> ParsedBundle  |
|  GraphService   - builds SecurityGraph + graph.json  |
|  QueryService   - runs QueryDefinitions              |
|  ScoringService - builds ApplicationScore + factors  |
|  ReportService  - renders Markdown posture report    |
+------------------------------------------------------+
| domain (pure types, rules, vocabularies)             |
|  entities, enums, relationships,                     |
|  scoring rules, query catalog                        |
+------------------------------------------------------+
| infrastructure (adapters)                            |
|  parsers: catalog / pipelines / SARIF / CycloneDX /  |
|           controls / releases                        |
|  graph: NetworkX adapter                             |
|  exporters: CSV, JSON, Markdown                      |
+------------------------------------------------------+
```

## Key invariants

- **Provenance on every node and edge.** Every entity carries a `Provenance` (source id, source path, parser, parser_version, ingested_at). Reports and exports can trace any claim back to a file.
- **Deterministic ingest.** Given the same workspace and the same pinned `now`, the `graph.json` is byte-identical. Relationship ids are derived from `{type}:{source}->{target}` so dedup is stable.
- **Discriminated union.** Each entity has a `kind` field that maps 1:1 to a Pydantic subclass. `entity_from_dict` reconstructs the right subclass on load.
- **Forbid unknown fields.** All entities use `extra="forbid"`. Schema drift is noisy rather than silent.
- **Explainable scoring.** Every factor includes `rule_id`, `description`, `impact`, `related_entity_id`, `evidence`. No "magic number" scores - see `docs/SCORING_MODEL.md`.

## Data flow

1. `IngestService.ingest(path)` calls each parser in order, collects entities + relationships into a `ParsedBundle`, then runs a non-fatal integrity pass that emits `ValidationIssue` records.
2. `GraphService.build(bundle)` pours the bundle into a `SecurityGraph` (NetworkX MultiDiGraph wrapper) and deduplicates.
3. `GraphService.export(graph, output_path)` writes `graph.json` with stable ordering, schema version, generator metadata and a `metadata` block that includes the counts and validation issues.
4. Downstream services (`QueryService`, `ScoringService`, `ReportService`, CSV exporter) accept a `SecurityGraph` - they do not re-read the workspace.

## Why NetworkX and not Neo4j (yet)

Neo4j is a valuable target but the MVP must run with zero infrastructure. NetworkX covers the traversal patterns we need (typed edges, incoming/outgoing, kind-filtered lookups) in pure Python and keeps the install surface to a handful of packages. A Neo4j adapter is on the P1 backlog and can slot in behind the same `SecurityGraph`-shaped interface.

## Extension points

- New **parsers**: add a module under `src/appsec_kg/infrastructure/parsers/`, produce `Entity` instances with provenance, register the call in `IngestService`.
- New **queries**: add a function in `src/appsec_kg/domain/query_definitions.py` and register a `QueryDefinition`. Write an integration test against the demo workspace.
- New **scoring rules**: add a method on `ScoringService` and wire it in `_score_application`. Each new rule must produce a `ScoreFactor` with a stable `rule_id` and be covered by a test.
- New **exporters**: add an adapter under `src/appsec_kg/infrastructure/exporters/`.
