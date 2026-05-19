# CLI Usage

Every command starts with `appsec-kg`. When invoked without arguments, the CLI shows help and exits with code 2.

| Command | Purpose |
| --- | --- |
| `appsec-kg version` | Print the installed version. |
| `appsec-kg --version` | Same, as a flag. |
| `appsec-kg init <path>` | Create the standard workspace layout under `<path>`. |
| `appsec-kg validate <workspace>` | Parse every file, report found/missing, counts per kind, validation issues. |
| `appsec-kg ingest <workspace> --out build/graph.json` | Build the graph and write `graph.json`. |
| `appsec-kg list-queries` | Print the query catalog. |
| `appsec-kg query <graph.json> <query-name> --format <fmt>` | Run one query; `--out` writes to a file. |
| `appsec-kg score <graph.json> --by application --format <fmt>` | Explainable posture score per application. |
| `appsec-kg report <graph.json> --format markdown --out reports/security-posture-report.md` | Full Markdown posture report. |
| `appsec-kg export <graph.json> --format csv --out reports/csv` | Write CSV bundle (entities + queries + scores). |
| `appsec-kg export <graph.json> --format json --out reports/graph.json` | Copy the graph JSON to the destination. |

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success. |
| `1` | The workspace / graph contained validation errors. |
| `2` | Usage error (unknown query, bad flag, missing file, invalid argument). |

## End-to-end walkthrough

```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # Windows PowerShell
source .venv/bin/activate              # macOS / Linux
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

appsec-kg --help
appsec-kg validate ./examples/demo-workspace
appsec-kg ingest ./examples/demo-workspace --out ./build/graph.json
appsec-kg list-queries
appsec-kg query ./build/graph.json repositories-without-owner --format table
appsec-kg query ./build/graph.json internet-facing-critical-dependencies --format markdown \
    --out ./reports/internet-facing-critical-dependencies.md
appsec-kg score ./build/graph.json --by application --format markdown \
    --out ./reports/posture-score.md
appsec-kg report ./build/graph.json --format markdown \
    --out ./reports/security-posture-report.md
appsec-kg export ./build/graph.json --format csv --out ./reports/csv
```

## Output formats per command

| Command | Supported `--format` |
| --- | --- |
| `query` | `table` (default), `json`, `markdown`, `csv` |
| `score` | `table` (default), `json`, `markdown` |
| `report` | `markdown` |
| `export` | `csv`, `json` |

## Tips

- Pin `now` via custom code when writing tests - `ScoringService(now=<datetime>)` and `IngestService(now=<datetime>)` accept a deterministic time for reproducible fixtures.
- Pipe JSON output into `jq`: `appsec-kg query build/graph.json control-coverage --format json | jq '.rows[]'`.
- The `export --format csv` command writes both entity CSVs (`applications.csv`, `findings.csv`, ...) and per-query CSVs under `queries/`.
