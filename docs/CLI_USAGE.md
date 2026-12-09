# CLI Usage

`appsec-kg` is a Typer-based CLI. All commands operate against the local filesystem; nothing reaches the network.

```bash
appsec-kg --help
```

## Global flags

These apply to every subcommand and live on the root callback:

| Flag | Default | Description |
| --- | --- | --- |
| `--version` | - | Print the installed version and exit. |
| `--log-format` | `auto` | `auto` (console on TTY, JSON when piped), `console`, or `json`. |
| `--log-level` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |
| `--config` | - | `appsec-kg.config.yaml` overriding the scoring weights, caps, bonuses, EPSS thresholds and required control families. Applies to `score`, `report`, `export`, `badge`, `explain`, `gate` and `diff`. See [`SCORING_MODEL.md`](SCORING_MODEL.md#tuning-the-weights). A missing or invalid file exits 2 (`CONFIG_ERROR`). |

Logs are emitted to `stderr` via `structlog`; the CLI's primary output stays on `stdout` so CI pipelines can pipe one without the other.

## Commands

### `version`

Print the installed version.

```bash
appsec-kg version
# appsec-kg 0.5.0
```

### `init <workspace>`

Scaffold the standard workspace folder layout (no-op if it already exists).

```bash
appsec-kg init ./my-workspace
```

### `validate <workspace>`

Parse every file in the workspace and report files found / missing / invalid without writing a graph.

```bash
appsec-kg validate ./examples/demo-workspace
```

The *Workspace files* table lists every file the loader reads: the fixed catalog, pipeline, control and release files, marked `missing` when absent, then each SARIF, CycloneDX, SPDX, OSV, Trivy, Grype, gitleaks, Dependabot and VEX file found, and `findings/sources.yaml` when present. A file whose name matches none of these patterns is not read, and not listed.

Two missing inputs are reported as warnings, so `validate` still exits 0: no `catalog/applications.yaml` (`missing-file`), and no findings file at all under `findings/` (`*.sarif`, `*.trivy.json`, `*.grype.json`, `*.gitleaks.json`, `*.dependabot.json`: `no-findings-sources`). Without the first, nothing is scored. Without the second, the graph holds no finding, which looks the same as a clean scan. `ingest` records both in `graph.json` under `metadata.issues`, and `gate` reads the second back: a `max_severity` rule on that graph exits 3 (see `gate` below).

Two kinds of VEX statement raise `vex-statement-unscoped` (see [`docs/SCORING_MODEL.md`](SCORING_MODEL.md#vex-suppression)): a `not_affected` or `fixed` statement that names no product, or only its own component, which clears the vulnerability in every application that has it; and a statement in any state that names a product no application matches, which applies to no application. Two VEX statements with the same id (an OpenVEX `@id` repeated) raise `vex-duplicate-id`, and only the first is ingested.

A finding marked `accepted_risk` that no active, unexpired exception in `controls/exceptions.yaml` covers raises an `accepted-risk-without-exception` warning: it still counts as open risk in the score, the risk queries and the gate (see [`docs/SCORING_MODEL.md`](SCORING_MODEL.md#finding-status)).

### `ingest <workspace>`

Ingest a workspace and write a deterministic `graph.json`.

```bash
appsec-kg ingest ./examples/demo-workspace --out ./build/graph.json
```

Optional enrichment flags (offline-only - the file paths must already exist):

| Flag | What it does |
| --- | --- |
| `--epss-feed <path>` | Apply EPSS v4 (FIRST.org daily snapshot, CSV or JSON). Populates `epss_score`, `epss_percentile`, `epss_observed_at`. Enables `SCR-EPSS`. |
| `--kev-feed <path>` | Apply CISA KEV (`known_exploited_vulnerabilities.json`). Populates `kev_listed`, `kev_added_at`, `kev_short_description`, `kev_ransomware_use`. Enables `SCR-KEV`. |
| `--opencre-cache <path>` | Apply offline OpenCRE snapshot. Populates `Control.cre_id` mappings to ASVS/NIST/ISO. |

Example with all enrichments:

```bash
appsec-kg ingest ./examples/demo-workspace \
  --epss-feed tests/fixtures/epss_demo.csv \
  --kev-feed tests/fixtures/kev_demo.json \
  --opencre-cache tests/fixtures/opencre_demo.json \
  --out ./build/graph.json
```

#### Linking scanner output to applications and repositories

SARIF results name their application and repository in `properties.application_id` / `properties.repository_id`. Trivy (`*.trivy.json`), Grype (`*.grype.json`), gitleaks (`*.gitleaks.json`) and Dependabot alerts (`*.dependabot.json`) have no such field, so the workspace declares the link once per file in the optional `findings/sources.yaml`:

```yaml
sources:
  - file: payments-api.gitleaks.json   # file name inside findings/
    repository_id: repo:payments-api
  - file: payments-api.trivy.json
    application_id: app:payments-api
```

Each entry names a file and at least one of `application_id` / `repository_id`, which must exist in the catalog. Every finding from that file gets those ids, so it is linked through `APP_HAS_FINDING` / `REPO_HAS_FINDING` and counts in the score (`SCR-001`, `SCR-002`) and in per-repository queries such as `secrets-active-in-default-branch`. A repository link is enough for scoring: the application is reached through its `APP_HAS_REPOSITORY` edge. Nothing is inferred from file names or scan targets:

- a scanner file with no entry raises a `scanner-source-unlinked` warning naming the file; its findings are ingested but belong to no application or repository;
- an entry whose id is not in the catalog raises a `scanner-source-unresolved` warning, and that id is not applied;
- a malformed `sources.yaml` (not a list, an entry without `file`, an entry with neither id, a file listed twice) is a parse error.

The link is part of each linked finding's id. The ids these scanners produce hash only their own coordinates (CVE and target, package URL, manifest path, file and line), none of which names the repository, so two repositories with the same vulnerable entry in `package-lock.json` would otherwise share one id. With the link hashed in, each linked application or repository keeps its own finding and is scored for it, while the same output repeated under the same link is still ingested once. Adding, changing or removing a file's entry therefore changes the ids of its findings: a `finding_ids` entry in `controls/exceptions.yaml` must use the id from a graph built with the link in place.

Independently of `sources.yaml`, a vulnerability reported by Trivy, Grype or Dependabot is also attached to a dependency already known from an SBOM when the package identifier matches (`DEPENDENCY_HAS_VULNERABILITY`), and is then scored through that dependency.

### `list-queries`

Print the catalog of available queries (22 built in, plus any registered by plugins).

```bash
appsec-kg list-queries
```

### `query <graph> <name>`

Run a pre-packaged query against a `graph.json`.

```bash
appsec-kg query ./build/graph.json repositories-without-owner --format table
appsec-kg query ./build/graph.json kev-exposed-applications --format markdown --out ./build/kev.md
appsec-kg query ./build/graph.json epss-prioritized-findings --format json
appsec-kg query ./build/graph.json top-blast-radius-dependencies --format csv
```

`--format` accepts `table` (default, Rich), `json`, `markdown`, `csv`. `--out` writes to a file instead of stdout.

### `score <graph>`

Compute the explainable posture score per application.

```bash
appsec-kg score ./build/graph.json --format table
appsec-kg score ./build/graph.json --format markdown --out ./build/scores.md
appsec-kg score ./build/graph.json --format json
```

In `--format json`, each score also lists `plugins_applied`, the third-party scoring rules that ran on it (`[]` without plugins; see [`docs/SCORING_MODEL.md`](SCORING_MODEL.md#plugin-rules)).

`--by` accepts `application` (default), `owner`, `environment`, `exposure` or `criticality`. The grouped views aggregate per-application scores into one row per group, showing app count, the **worst grade**, and the average / min / max score (sorted worst-first). An app with several environments contributes to each; apps with no owner/environment fall into an explicit `(unassigned)` bucket. An `owner_id` that resolves to no `Owner` is grouped as `(unresolved: <id>)` rather than inventing a team. In `--format json`, each group also carries `group_key`, a stable id to join on (the display `group` can repeat or change on rename).

```bash
appsec-kg score ./build/graph.json --by exposure --format markdown
appsec-kg score ./build/graph.json --by owner --format json
```

### `report <graph>`

Render the full posture report.

```bash
# Markdown report (default)
appsec-kg report ./build/graph.json --out ./reports/posture.md

# Self-contained HTML report (sortable tables, no external assets)
appsec-kg report ./build/graph.json --format html --out ./reports/posture.html
```

Without `--out`, the report goes to `reports/security-posture-report.md`, or `reports/security-posture-report.html` with `--format html`.

### `export <graph>`

Export CSVs (one per query + entity tables) or a copy of the graph JSON.

```bash
appsec-kg export ./build/graph.json --format csv --out ./build/csv
appsec-kg export ./build/graph.json --format json --out ./build/graph.copy.json
```

For CSV, `--out` is a directory (default `reports/csv`); for JSON, a file (default `reports/graph.json`). The JSON copy has the text of the graph with LF line endings.

### `diff <base> <head>`

Compare two `graph.json` snapshots and surface deltas. Designed for PR review and CI.

```bash
appsec-kg diff ./build/graph.yesterday.json ./build/graph.today.json --format markdown
appsec-kg diff ./build/old.json ./build/new.json --fail-on regressions   # exit 1 on regression
appsec-kg diff ./build/old.json ./build/new.json --fail-on any-change    # exit 1 on any diff
appsec-kg diff ./build/old.json ./build/new.json --fail-on never         # always exit 0
```

`--format` accepts `table` (default), `json`, `markdown`.

`--fail-on regressions` exits 1 when at least one entry is a `regression` or a
`critical_regression` (the `severity` field in JSON, a `!` in the table, the *Regressions*
section in Markdown). These entries count:

| Entry | Change between base and head | Severity |
| --- | --- | --- |
| `node_added` | a finding of severity `critical` or `high` | `regression` |
| `node_added` | a vulnerability with `kev_listed: true` | `critical_regression` |
| `node_changed` | a finding reopened: its status leaves `resolved` or `false_positive` for `open`, `triaged`, `in_progress` or `accepted_risk`, or leaves `accepted_risk` for `open`, `triaged` or `in_progress` | `regression` |
| `node_changed` | a finding's severity raised while its status is anything but `resolved` or `false_positive` | `regression` |
| `node_changed` | a vulnerability's `kev_listed` going from `false` to `true` | `critical_regression` |
| `node_changed` | a vulnerability's EPSS score crossing a scoring threshold upwards: `0.3` or `0.7`, the same thresholds `SCR-EPSS` uses (no EPSS score counts as below `0.3`) | `regression` |
| `score_changed` | an application's score dropping by 3 points or more (an application missing from the head graph scores 0) | `regression` |

Everything else is `info` and passes: removed nodes, added or removed edges, a finding
resolved or its severity lowered, a finding moved from `open`, `triaged` or `in_progress` to
`accepted_risk` or `false_positive`, from `accepted_risk` to `false_positive`, or between
`resolved` and `false_positive`, `kev_listed` going back to `false`, EPSS falling or moving
within a band, a score drop of 1 or 2 points, and any other field change. A `node_changed`
regression names its reason in the summary, e.g. `Changed finding: reopened: resolved -> open`.

`resolved` and `false_positive` take a finding out of the score. `SCR-001` and `SCR-002`
still count an `accepted_risk` finding unless an active exception covers it, which the node
alone does not show, so the finding rules treat `accepted_risk` as counted: a finding leaving
`resolved` for `accepted_risk` is a reopening and a severity raised on an `accepted_risk`
finding counts, even when the application's penalty cap hides the change from the score
delta.

Node entries are classified from the node alone. A KEV-listed vulnerability counts even when
a VEX statement clears it, although `SCR-KEV` then skips it in the score.

### `gate <graph> --policy gate.yaml`

CI gate. Evaluates a YAML policy against a graph and exits 1 on any violation.

```bash
appsec-kg gate ./build/graph.json --policy ./examples/gate.demo.yaml
appsec-kg gate ./build/graph.json --policy gate.yaml --format markdown --out ./reports/gate.md
appsec-kg gate ./build/graph.json --policy gate.yaml --sarif-out ./reports/gate.sarif
```

`--out` and `--sarif-out` must name two different files, and neither may be the graph or the policy; both are checked before either is written (see [Output files](#output-files)). The optional `--sarif-out` writes a SARIF 2.1.0 file with one `result` per violation. GitHub code scanning refuses a result that has no location, so each result points at the policy file, at the line of the rule that failed. The driver version is the appsec-kg version. The policy path is written the way it was passed to `--policy`: a relative path stays a relative URI, which GitHub resolves against the repository root, and an absolute path becomes a `file://` URI. To upload the file with `github/codeql-action/upload-sarif`, run the gate from the repository root and pass `--policy` as a relative path.

The policy holds four rule types; `examples/gate.demo.yaml` uses two of them.

| Type | Fails when | Notes |
| --- | --- | --- |
| `query_max` | the catalog query `query` returns more than `max_rows` rows (default 0) | `filter` keeps only the rows whose columns hold the given values. Every `filter` key must be a column of the query, or the policy is a `GATE_ERROR` (exit 2); `appsec-kg query <graph> <name> --format json` lists the columns. Values compare as text, ignoring case: `critical` matches `Critical`, and a boolean column matches `true` or `false`. |
| `min_score` | an application scores below `threshold` | Needs at least one application. |
| `max_severity` | a finding in status `finding_status` (default `open`) has a severity above `severity` | A finding at exactly `severity` passes. Needs a findings file: on a graph whose `ingest` found none (`no-findings-sources`), the rule exits 3. A finding covered by an active exception that has not expired is not counted, the same test the score's `SCR-001` / `SCR-002` apply; `--format json` reports how many were left out as `excepted`. With the default `finding_status: open`, an `accepted_risk` finding no such exception covers counts as open, since the status alone waives nothing; a `false_positive` or `resolved` finding never counts. A VEX statement waives no finding, here or in the score: VEX clears a vulnerability in a component, not a finding. Record an exception to waive a finding. |
| `policy_coverage_min` | fewer than `min_coverage_pct` percent of applications have an enforced control of `control_family` | `control_family` is compared ignoring case. The covered share is compared exactly: 199 of 200 applications is below 100. The reported `coverage_pct` is rounded down (99). Needs at least one application. |

**The gate fails closed.** If the graph has no entities, or the policy declares no rules, every
rule would be satisfied vacuously and the gate would exit 0 — so a failed artifact download or a
wrong workspace path would turn a blocking gate green. In that situation `gate` refuses to render
a verdict and exits **3** (`GATE_NOT_EVALUATED`) instead. The same goes for a single rule with
nothing to measure: `min_score` and `policy_coverage_min` on a graph with no application (for
example, one ingested without `catalog/applications.yaml`) exit **3** instead of passing.
`max_severity` counts findings, and zero findings is a genuine pass when a scanner ran and
found nothing: a findings file with no results passes. When no findings file reached the
workspace at all, `ingest` records a `no-findings-sources` warning in `graph.json` under
`metadata.issues`, and a `max_severity` rule on that graph exits **3** as well. `query_max`
counts the rows of any query and has no such check, so a `query_max` rule over findings still
passes on a graph with none; `validate` shows the warning. Pass `--allow-empty-graph` when an
empty graph, a graph with no application, or a workspace with no findings file is the expected
input.

```bash
appsec-kg gate ./build/graph.json --policy gate.yaml --allow-empty-graph   # accept a vacuous pass
```

### `explain <graph> <entity_id>`

Drill-down over a single entity: payload, inbound/outbound edges, and (for applications) every `ScoreFactor` that contributed to the posture score with evidence.

```bash
appsec-kg explain ./build/graph.json app:payments-api
appsec-kg explain ./build/graph.json finding:1a2b3c4d --format json --out ./reports/explain.json
```

`--format` accepts `markdown` (default) or `json`.

### `badge <graph>`

Generate an embeddable SVG badge from the worst grade across all applications.

```bash
appsec-kg badge ./build/graph.json --out ./reports/badge.svg
appsec-kg badge ./build/graph.json --label "appsec" --out ./reports/badge.svg
```

Embed in any README with:

```markdown
![posture](./reports/badge.svg)
```

`--label` is free text; it is escaped, so `R&D` or `<team>` print as written. A graph with no application to grade (an empty graph, or one ingested without `catalog/applications.yaml`) gives a gray `n/a` badge and exit 0: the badge never shows a grade that was not computed, and it is not a verdict. To fail a pipeline on such a graph, use `gate`, which exits 3.

## Flag reference

Generated from the CLI itself (`appsec-kg <command> --help` shows the same). `-o`, `-f` and `-p` are short forms of `--out`, `--format` and `--policy`.

#### `badge <graph_path>`

| Flag | Default | Help |
| --- | --- | --- |
| `--out`, `-o` | `badge.svg` | Path for the rendered SVG. |
| `--label` | `posture` | Left-hand label printed on the badge. |

#### `diff <base> <head>`

| Flag | Default | Help |
| --- | --- | --- |
| `--format`, `-f` | `table` | Output format: table, json, markdown. |
| `--out`, `-o` | - | Write output to a file instead of stdout. |
| `--fail-on` | `regressions` | Exit non-zero policy: never \| regressions \| any-change. |

#### `explain <graph_path> <entity_id>`

| Flag | Default | Help |
| --- | --- | --- |
| `--format`, `-f` | `markdown` | Output format: markdown or json. |
| `--out`, `-o` | - | Write output to a file instead of stdout. |

#### `export <graph_path>`

| Flag | Default | Help |
| --- | --- | --- |
| `--format`, `-f` | `csv` | Output format: csv or json. |
| `--out`, `-o` | - | Destination directory for CSVs [default: reports/csv], or file path for JSON [default: reports/graph.json]. |

#### `gate <graph_path>`

| Flag | Default | Help |
| --- | --- | --- |
| `--policy`, `-p` | `gate.yaml` | Path to the gate policy YAML. |
| `--format`, `-f` | `table` | Output format: table, json, markdown. |
| `--out`, `-o` | - | Write output to a file instead of stdout. |
| `--sarif-out` | - | Optional path to also write a SARIF 2.1.0 file (one result per violation). |
| `--allow-empty-graph` | off | Report PASS even when the graph has no entities, the policy has no rules, a min_score / policy_coverage_min rule finds no application to measure, or a max_severity rule runs on a graph ingested with no findings file. Off by default: an unevaluated gate fails closed. |

#### `ingest <workspace>`

| Flag | Default | Help |
| --- | --- | --- |
| `--out`, `-o` | `build/graph.json` | Path for the generated graph.json file. |
| `--epss-feed` | - | Optional EPSS v4 snapshot (FIRST.org CSV or JSON) to enrich vulnerabilities with exploit probability. |
| `--kev-feed` | - | Optional CISA KEV catalog JSON to flag known-exploited vulnerabilities. |
| `--opencre-cache` | - | Optional offline OpenCRE snapshot to map controls to ASVS/NIST/ISO IDs. |

#### `init <workspace>`

No options.

#### `list-queries`

No options.

#### `query <graph_path> <query_name>`

| Flag | Default | Help |
| --- | --- | --- |
| `--format`, `-f` | `table` | Output format: table, json, markdown, csv. |
| `--out`, `-o` | - | Write the output to a file instead of stdout. |

#### `report <graph_path>`

| Flag | Default | Help |
| --- | --- | --- |
| `--format`, `-f` | `markdown` | Output format: markdown or html. |
| `--out`, `-o` | - | Path for the rendered report [default: reports/security-posture-report.md, or .html with --format html]. |

#### `score <graph_path>`

| Flag | Default | Help |
| --- | --- | --- |
| `--by` | `application` | Dimension: application (default), owner, environment, exposure, criticality. |
| `--format`, `-f` | `table` | Output format: table, json, markdown. |
| `--out`, `-o` | - | Write the output to a file instead of stdout. |

#### `validate <workspace>`

No options.

#### `version`

No options.

## Output files

Every file a command writes goes through the same checks: `--out` of any command, `gate --sarif-out`, and the default targets of `ingest`, `report`, `export` and `badge`.

- A target that is a file the command reads is refused before anything is written: `INVALID_OUTPUT_PATH`, exit 2. That is the input graph (both graphs for `diff`), the gate policy, and for `ingest` every workspace file it reads and the files passed to `--epss-feed`, `--kev-feed` and `--opencre-cache`. Another name for the same file counts: a hard link, or another letter case on a file system that ignores case.
- A directory target is refused the same way. `export --format csv` is the exception: it writes into a directory, and refuses a target that is a file.
- A file that cannot be written (its parent is a file, no permission, a full disk) is `EXPORT_ERROR`, exit 2. It never exits 1, which from `diff` and `gate` means a regression or a violated policy.
- Files are UTF-8 and written with no newline translation, so a command writes the same bytes on every platform: LF line endings, and the CRLF row terminators the `csv` module emits in CSV. A payload written with `--out` is byte-identical to what the command prints on stdout. The one exception is the `graph.json` that `ingest` writes, which gets the platform's line endings (CRLF on Windows).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | success |
| 1 | validation error / gate violation / regression detected |
| 2 | parse/workspace/configuration error (missing or malformed graph, invalid YAML, unknown query, unknown entity id, bad `--out` or `--sarif-out` target, an output file that cannot be written, missing or invalid gate policy, missing or invalid `--config` file) |
| 3 | the gate ran but could not evaluate the policy (empty graph, a policy with no rules, a `min_score` / `policy_coverage_min` rule on a graph with no application, or a `max_severity` rule on a graph ingested with no findings file) |

The 1-vs-3 split on `gate` is deliberate and worth wiring into CI: **1 means the policy was
evaluated and violated**, **3 means the verdict is meaningless** because there was nothing to
check. A gate that cannot evaluate fails closed rather than reporting a vacuous `PASS` — pass
`--allow-empty-graph` if an empty graph is legitimately expected.

Every `AppSecKgError` carries a stable `code` (e.g. `WORKSPACE_NOT_FOUND`, `PARSE_ERROR`, `UNKNOWN_QUERY`, `GATE_ERROR`, `DIFF_ERROR`). The CLI renders them as `[CODE] message` plus an optional `hint:` line. See `src/appsec_kg/errors.py` for the full hierarchy.

## Input files

These rules apply to every file appsec-kg reads: workspace YAML and JSON, scanner output,
the EPSS/KEV/OpenCRE feeds, `graph.json` and the gate policy.

- The file must be UTF-8 and at most 64 MiB. A larger file, or one in another encoding, is
  refused. Windows PowerShell 5.1 writes UTF-16 when output is redirected with `>`.
- Strings must be valid Unicode. A JSON or YAML escape for an unpaired UTF-16 surrogate
  (`"\ud800"` to `"\udfff"` outside a valid JSON pair) is refused, wherever it appears in the
  file. YAML does not join escaped pairs: write a character beyond U+FFFF as `"\U0001F600"`,
  or as the character itself.
- YAML aliases (`*name`) are refused: a few hundred bytes of nested aliases can expand into
  billions of values. An anchor (`&name`) that nothing refers to is still accepted.
- The boolean fields `enforced` (controls) and `has_sbom`, `has_code_scanning`,
  `has_secret_scanning` (pipelines) take an unquoted `true` or `false` (YAML 1.1 also reads an
  unquoted `yes`/`no`/`on`/`off` as a boolean). A quoted `"false"`, a number or `null` is
  refused instead of guessed at. Leaving the field out keeps its default: `enforced` is `true`,
  the pipeline flags are `false`.
- A file with the wrong shape (a list where a mapping belongs, a number where a string
  belongs, a node without `kind`) is a `PARSE_ERROR`, exit 2, naming the file and, where
  known, the entry (`applications[3]`, `runs[0].results[2]`, `nodes[12]`). For the gate
  policy the code is `GATE_ERROR`, also exit 2. None of these ends in a traceback.
