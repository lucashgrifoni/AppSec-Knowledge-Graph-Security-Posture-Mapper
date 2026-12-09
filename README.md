# AppSec Knowledge Graph / Security Posture Mapper

[![CI](https://github.com/lucashgrifoni/AppSec-Knowledge-Graph-Security-Posture-Mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/lucashgrifoni/AppSec-Knowledge-Graph-Security-Posture-Mapper/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> CLI-first **ASPM** (Application Security Posture Management) that ingests catalog, SBOM, SARIF, native scanner output and VEX into a deterministic knowledge graph with provenance on every node and edge; calculates an explainable posture score per application using CVSS, EPSS, KEV and VEX; and ships gates, diffs and badges so CI pipelines can act on the result.

> **Version 0.5.0** (December 2026): a hardening release. The CI gate fails closed, malformed input is a parse error instead of a traceback, scanner findings count toward the score, and VEX statements are scoped to the product and component they name. Several exit codes and score semantics changed; read **Changed (breaking)** in [`CHANGELOG.md`](CHANGELOG.md) before upgrading a pipeline. Roadmap: [`docs/ROADMAP.md`](docs/ROADMAP.md). 828 tests; coverage gate 80% (currently 93%).

## What `appsec-kg` does

**Ingest** (offline; nothing reaches the network):
- Catalog YAML (applications, owners, repositories, services, pipelines, controls, policies, exceptions, releases).
- SARIF 2.1.0.
- CycloneDX 1.4 - 1.6 JSON (the test fixtures exercise 1.5).
- SPDX 2.3 - 3.0.
- OSV (osv.dev export).
- CycloneDX VEX 1.5 and OpenVEX 0.x.
- Trivy JSON, Grype JSON, gitleaks JSON, GitHub Dependabot alerts JSON (linked to an application or repository through `findings/sources.yaml`; see [docs/CLI_USAGE.md](docs/CLI_USAGE.md)).

**Enrich** (offline snapshots; user supplies the file):
- EPSS v4 (FIRST.org daily snapshot).
- CISA KEV catalog.
- OpenCRE crosswalk (ASVS / NIST 800-53 / ISO 27001 / OWASP frameworks).

**Domain model**: 25 entity kinds. `Sbom` is emitted from CycloneDX/SPDX during ingest; the other supply-chain primitives (`Image`, `Layer`, `Registry`, `Attestation`, `Advisory`, `Exploit`) and VEX statements round out the model (the former are reserved for plugins/future ingestion). Every entity carries Pydantic `extra="forbid"` plus required provenance.

**Queries**: 22 pre-packaged queries (10 from 0.1.0, 3 from 0.2.0, 9 new in 0.3.0) over the graph with 4 output formats (`table`, `json`, `markdown`, `csv`). Third-party queries can register via Python `entry_points`.

**Scoring**: 0-100 explainable score per application; 18 `SCR-*` penalty/bonus rules including `SCR-EPSS`, `SCR-KEV`, `SCR-BONUS-VEX`. Every factor has a `rule_id` and evidence so the result is defensible in a review.

**Outputs**: Markdown posture report, self-contained HTML report (sortable tables, no external assets), CSV bundle, JSON, SVG posture badge.

**DevSecOps integration**:
- `appsec-kg diff <base> <head>` - regression detection between runs.
- `appsec-kg gate --policy gate.yaml` - CI gate with optional SARIF output; each violation points at its rule in the policy file, the location GitHub code scanning requires.
- `appsec-kg explain <entity_id>` - drill-down over an entity with every score factor and edge.
- `appsec-kg badge` - SVG badge embeddable in any README.

## Install

Requires Python 3.12 or newer (CI tests 3.12, 3.13 and 3.14).

```bash
python -m venv .venv
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
# macOS / Linux
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

> **Windows:** if the clone sits under a deep path, `pip install` can fail mid-install with `OSError: [Errno 2] No such file or directory` on a nested dependency file. That is the 260-character `MAX_PATH` limit, not a packaging bug — some dependencies ship very long test-file paths. Either clone closer to the drive root or create the virtualenv at a short path (`python -m venv C:\venvs\appsec-kg`) and install from the project directory with that interpreter. The same limit applies at run time: a workspace or `--out` path longer than 260 characters can fail with `WORKSPACE_NOT_FOUND` or a Windows path error, so keep workspaces under a short path too.

## Quickstart

```bash
appsec-kg --help
appsec-kg version
# appsec-kg 0.5.0

# Validate the shipped example workspace
appsec-kg validate ./examples/demo-workspace

# Ingest with full enrichment (offline snapshots ship under tests/fixtures/)
appsec-kg ingest ./examples/demo-workspace \
  --epss-feed tests/fixtures/epss_demo.csv \
  --kev-feed  tests/fixtures/kev_demo.json \
  --opencre-cache tests/fixtures/opencre_demo.json \
  --out ./build/graph.json

# List queries (22 available)
appsec-kg list-queries

# Run a query
appsec-kg query ./build/graph.json kev-exposed-applications --format markdown
appsec-kg query ./build/graph.json top-blast-radius-dependencies --format json | jq

# Explainable posture score per application
appsec-kg score ./build/graph.json --format markdown --out ./reports/scores.md

# Full posture report
appsec-kg report ./build/graph.json --format markdown --out ./reports/report.md
appsec-kg report ./build/graph.json --format html     --out ./reports/report.html

# CSV bundle (entities + queries + scores)
appsec-kg export ./build/graph.json --format csv --out ./reports/csv

# Drill down on one entity (every fact + score factor)
appsec-kg explain ./build/graph.json app:payments-api

# Posture badge (embeddable SVG)
appsec-kg badge ./build/graph.json --out ./reports/badge.svg

# DevSecOps gate: exit 0 pass, 1 violated (the demo policy is violated on purpose),
# 2 configuration error, 3 nothing to evaluate. Optional SARIF for the GitHub Security tab.
appsec-kg gate ./build/graph.json \
  --policy ./examples/gate.demo.yaml \
  --sarif-out ./reports/gate.sarif

# Diff between two runs (regression detection; exit 1 when a regression is found).
# Ingest both sides with the same feeds, or the missing enrichment shows up as a regression.
appsec-kg ingest ./examples/demo-workspace \
  --epss-feed tests/fixtures/epss_demo.csv \
  --kev-feed  tests/fixtures/kev_demo.json \
  --opencre-cache tests/fixtures/opencre_demo.json \
  --out ./build/graph.new.json
appsec-kg diff ./build/graph.json ./build/graph.new.json \
  --format markdown --fail-on regressions
```

## Example output

`appsec-kg score ./build/graph.json --format markdown` (summary table; the default `table` format adds a top-factor column):

```markdown
| Application | Criticality | Exposure | Score | Grade |
| --- | --- | --- | --- | --- |
| Payments API | high | internet_facing | 0 | F |
| Marketing Site | medium | internet_facing | 50 | D |
| Admin Portal | high | internal | 68 | C |
```

Worst-first. These are the scores for the **enriched** graph built by the `ingest` command above — the EPSS and KEV feeds are what drive Payments API to `F` (`SCR-EPSS` on three dependencies, `SCR-KEV` on two). Ingesting the same workspace without `--epss-feed`/`--kev-feed` yields 58/`D`, 80/`B` and 63/`C` instead.

The score is **explainable**: `appsec-kg explain app:payments-api` lists every `SCR-001`, `SCR-EPSS`, `SCR-KEV` factor with the evidence path, the rule id, and the entity it points at, and `appsec-kg explain app:marketing-site` shows the `SCR-BONUS-VEX` its own VEX statement (`vex/marketing-site.vex.json`) earns for CVE-2020-11023 in jquery. A VEX statement counts only for the product and component it names.

## Posture badge

`appsec-kg badge ./build/graph.json --out ./reports/badge.svg`:

```markdown
![posture](./reports/badge.svg)
```

The badge reports the **worst** grade across all applications - the conservative choice a release gate would make. A graph with no application to grade gets a gray `n/a` badge, not a grade; `gate` is what fails a pipeline on it.

## Documentation

- [`docs/CLI_USAGE.md`](docs/CLI_USAGE.md) - every command, every flag, every exit code.
- [`docs/DATA_MODEL.md`](docs/DATA_MODEL.md) - 25 entities, 34 relationship types, enums, provenance, Mermaid diagram.
- [`docs/SCORING_MODEL.md`](docs/SCORING_MODEL.md) - rule table (`SCR-001` ... `SCR-BONUS-VEX`), VEX suppression, capped penalties.
- [`docs/QUERY_CATALOG.md`](docs/QUERY_CATALOG.md) - 22 queries grouped by release.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - layering, ingest pipeline, enrichment overlay, plugin discovery, observability.
- [`docs/ROADMAP.md`](docs/ROADMAP.md) - shipped releases (0.1.0 to 0.5.0), the open backlog and the bar for 1.0.0.
- [`docs/UI_REQUIREMENTS.md`](docs/UI_REQUIREMENTS.md) - shape a future UI needs from `graph.json`.

Published JSON Schemas (Draft 2020-12) live under [`schemas/`](schemas/) and are regenerated from the Pydantic models via `python scripts/generate_schemas.py`.

## Project layout

```text
src/appsec_kg/
  domain/           # entities, enums, relationships, scoring, query catalog, gate policy, config
  application/      # use cases: ingest, graph, query, score, report, diff, gate, explain, integrity
  infrastructure/   # parsers, exporters, graph adapters
  presentation/     # Typer CLI
  errors.py         # AppSecKgError hierarchy
  observability/    # structlog setup, run_id contextvars
  plugins.py        # entry_points discovery for third-party extensions
tests/
  unit/             # parsers, scoring helpers, fingerprint, errors, OSV/EPSS/KEV/SPDX/scanner
  integration/      # demo-workspace end-to-end, diff/gate/explain, snapshots, JSON Schemas
  fixtures/golden/  # snapshot baselines (Markdown report, CSV bundle, scores)
examples/
  demo-workspace/   # synthetic but realistic AppSec data
  gate.demo.yaml    # example CI gate policy
schemas/            # auto-generated JSON Schemas (Draft 2020-12)
scripts/
  generate_schemas.py
docs/               # see above
```

## Development

```bash
python -m pytest
python -m pytest --cov=appsec_kg --cov-fail-under=80
python -m ruff check .
python -m ruff format --check .
python scripts/generate_schemas.py   # regenerate JSON Schemas after domain changes
python -m pip install pre-commit && pre-commit install   # optional: ruff, gitleaks and other hooks
```

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for setup, code style, PR checklist, and commit conventions.

## Security

To report a vulnerability, please follow [`SECURITY.md`](SECURITY.md) - do not open public GitHub issues for security bugs.

## License

MIT - see [`LICENSE`](LICENSE).

## Repository wiki

[Source-linked repository guide](openwiki/quickstart.md) · [OpenWiki setup and maintenance](docs/openwiki.md).
