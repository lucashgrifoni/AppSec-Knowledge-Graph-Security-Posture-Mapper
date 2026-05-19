# AppSec Knowledge Graph / Security Posture Mapper

[![CI](https://github.com/lucashgrifoni/AppSec-Knowledge-Graph-Security-Posture-Mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/lucashgrifoni/AppSec-Knowledge-Graph-Security-Posture-Mapper/actions/workflows/ci.yml)

A CLI-first MVP that ingests local AppSec / DevSecOps artifacts (catalog YAML, SARIF, CycloneDX, pipelines, controls, releases), normalizes them into a typed domain model, builds a risk graph in memory, runs pre-packaged queries, calculates an explainable posture score per application, and exports reports in Markdown, JSON and CSV.

> Status: **MVP** - 45+ tests green, ruff clean, fully reproducible from the shipped demo workspace.

---

## Why

Security programs accumulate data across many tools - code scanning (SARIF), SBOM (CycloneDX), pipelines, ownership catalogs, controls, exceptions and release evidence. Each system has a partial view. This project stitches those views into one **knowledge graph**, so you can answer questions like:

- Which repositories have no owner?
- Which internet-facing applications depend on a known-critical component?
- Which pipelines are shipping to production without an SBOM?
- Which critical findings have no compensating control?
- Which applications ship without a threat model?
- Where are exceptions expiring?

...and then it gives each application an **explainable posture score** you can defend in a review.

## Install (editable, for development)

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

## Quickstart

```bash
appsec-kg --help
appsec-kg version

# Validate the shipped example workspace
appsec-kg validate ./examples/demo-workspace

# Ingest into a graph
appsec-kg ingest ./examples/demo-workspace --out ./build/graph.json

# Run a query (try `appsec-kg list-queries` for the catalog)
appsec-kg query ./build/graph.json repositories-without-owner --format table
appsec-kg query ./build/graph.json internet-facing-critical-dependencies --format markdown

# Explainable posture score
appsec-kg score ./build/graph.json --by application --format markdown --out ./reports/posture-score.md

# Full report
appsec-kg report ./build/graph.json --format markdown --out ./reports/security-posture-report.md

# CSV bundle (entities + queries + scores)
appsec-kg export ./build/graph.json --format csv --out ./reports/csv
```

## Example output (from the shipped demo)

`appsec-kg score ./build/graph.json --by application`:

```
+---------------+-------------+-----------------+-------+-------+
| Application   | Criticality | Exposure        | Score | Grade |
+---------------+-------------+-----------------+-------+-------+
| Marketing Site| medium      | internet_facing |    78 | B     |
| Admin Portal  | high        | internal        |    63 | C     |
| Payments API  | high        | internet_facing |    63 | C     |
+---------------+-------------+-----------------+-------+-------+
```

`appsec-kg query ./build/graph.json internet-facing-critical-dependencies`:

```
+-----------------+----------------+----------------+---------+----------------+
| application_id  | repository_id  | dependency     | version | vulnerability  |
+-----------------+----------------+----------------+---------+----------------+
| app:marketing-..| repo:marketin..| lodash-compat  | 4.17.15 | CVE-2022-98765 |
| app:payments-api| repo:payments..| log4j-compat   | 2.14.1  | CVE-2021-44999 |
| app:payments-api| repo:payments..| lodash-compat  | 4.17.15 | CVE-2022-98765 |
+-----------------+----------------+----------------+---------+----------------+
```

## What the MVP does (and does not)

**Does**
- Reads local files only (no network calls, no tokens).
- Normalizes catalog, SARIF, CycloneDX, pipelines, controls, releases into one domain model.
- Builds a deterministic graph with provenance on every node and edge.
- Ships a query catalog (10 queries out-of-the-box) with four output formats.
- Calculates an explainable posture score per application (rules documented in `docs/SCORING_MODEL.md`).
- Produces a Markdown posture report plus JSON / CSV exports.

**Does not (yet)**
- No UI, no web service, no auth, no multi-tenant SaaS.
- No Neo4j in the MVP (NetworkX is the default; Neo4j is P1 on the roadmap).
- No real production data - the demo workspace is fully synthetic.

## Project layout

```text
src/appsec_kg/
  domain/           # entities, enums, relationships, scoring rules, query definitions
  application/      # use cases: ingest, graph, query, score, report, scoring
  infrastructure/   # parsers, exporters, graph adapters
  presentation/     # Typer CLI
tests/
  unit/
  integration/
examples/
  demo-workspace/   # synthetic but realistic AppSec data
docs/
  ARCHITECTURE.md
  DATA_MODEL.md
  CLI_USAGE.md
  QUERY_CATALOG.md
  SCORING_MODEL.md
  ROADMAP.md
  UI_REQUIREMENTS.md
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - layering, invariants, extension points.
- [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) - entities, relationships, enums, provenance.
- [`docs/CLI_USAGE.md`](docs/CLI_USAGE.md) - every command, every flag.
- [`docs/QUERY_CATALOG.md`](docs/QUERY_CATALOG.md) - the ten shipped queries.
- [`docs/SCORING_MODEL.md`](docs/SCORING_MODEL.md) - the scoring rules and grade thresholds.
- [`docs/ROADMAP.md`](docs/ROADMAP.md) - P0 (shipped), P1, P2.
- [`docs/UI_REQUIREMENTS.md`](docs/UI_REQUIREMENTS.md) - what a future UI will need.

## Development

```bash
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for setup, code style, PR checklist, and commit conventions.

## Security

To report a vulnerability, please follow [`SECURITY.md`](SECURITY.md) - do not open public GitHub issues for security bugs.

## License

MIT - see [`LICENSE`](LICENSE).
