# Query Catalog

Ten pre-packaged queries ship with the MVP. Each is deterministic, runs in memory against the loaded `graph.json`, and is covered by an integration test.

| Name | Severity | Purpose |
| --- | --- | --- |
| `repositories-without-owner` | medium | Repositories with no `owner_id`, or with an `owner_id` that does not resolve. |
| `internet-facing-critical-dependencies` | critical | Internet-facing apps whose dependencies carry critical vulnerabilities. |
| `pipelines-without-sbom` | high | Pipelines shipping code without producing an SBOM. |
| `critical-findings-without-control` | critical | Open, critical findings that are not covered by an **active** exception. |
| `apps-without-threat-model` | high | Applications without a threat model; flagged as required for high / tier_zero. |
| `shared-vulnerable-dependencies` | high | Vulnerable dependencies reused across two or more applications. |
| `expired-exceptions` | medium | Security exceptions whose status is `expired` or whose `expires_at` has passed. |
| `control-coverage` | medium | Per-application view of required vs covered control families, with coverage %. |
| `posture-by-application` | info | Headline posture signals per application (findings, vulns, TM, SBOM). |
| `release-readiness-gaps` | high | Releases missing evidence (SBOM, SAST, threat model) for their criticality. |

## Invocation

```bash
appsec-kg list-queries
appsec-kg query ./build/graph.json repositories-without-owner --format table
appsec-kg query ./build/graph.json internet-facing-critical-dependencies --format markdown --out ./reports/internet-facing-critical-dependencies.md
appsec-kg query ./build/graph.json control-coverage --format json
appsec-kg query ./build/graph.json shared-vulnerable-dependencies --format csv --out ./reports/shared-vulnerable-dependencies.csv
```

## Output formats

| Format | Use case |
| --- | --- |
| `table` | Default. Renders a Rich table in the terminal. |
| `json` | Structured input for other tooling. Includes query name, description, columns, row count and rows. |
| `markdown` | Ready to paste into a PR or ticket. |
| `csv` | Spreadsheet-friendly; one row per record. |

## Defining new queries

Each query is a pure function `(SecurityGraph) -> list[QueryRow]` registered in `src/appsec_kg/domain/query_definitions.py`. The `QueryDefinition` dataclass carries:

- `name` (stable CLI id)
- `description`
- `columns` (order preserved in all output formats)
- `severity` (info / low / medium / high / critical)
- `runner` (the function)

Keep runners deterministic and sort their rows before returning them - the integration tests depend on it.
