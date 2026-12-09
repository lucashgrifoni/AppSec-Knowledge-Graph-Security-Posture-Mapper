# Scoring Model

The scoring engine produces **one score per application**, each auditable down to the rule that moved the needle. Every factor carries a `rule_id`, a human description, the impact on the score, the related entity and (where available) the evidence source path.

## Overview

- **Base**: 100 (clamped to `[0, 100]`).
- **Letter grades**: `A` 90-100, `B` 75-89, `C` 60-74, `D` 45-59, `F` <45.
- **Bonus cap**: 15 points combined across all positive factors.
- **Determinism**: the same `graph.json` produces the same factors in the same order.
- **Source of truth**: `src/appsec_kg/application/scoring_service.py` (rule implementations) and `src/appsec_kg/domain/scoring.py` (`PenaltyAccumulator`, `apply_capped_penalty`, `ApplicationScore`, `ScoreFactor`).

## Rules

| Rule | Type | Impact | Cap | Condition | Source entity |
| --- | --- | --- | --- | --- | --- |
| `SCR-001` | penalty | -20 per critical | -40 | open critical finding without active exception (see [Finding status](#finding-status)) | finding |
| `SCR-002` | penalty | -8 per high | -24 | open high finding without active exception (see [Finding status](#finding-status)) | finding |
| `SCR-003` | penalty | -15 per critical | -30 | critical dependency on internet-facing app | vulnerability |
| `SCR-004` | penalty | -5 per high | -15 | high-severity dependency | vulnerability |
| `SCR-005` | penalty | -10 | - | pipeline ships without SBOM (criticality high/tier_zero only) | pipeline |
| `SCR-006` | penalty | -8 | - | pipeline has no code scanning | pipeline |
| `SCR-007` | penalty | -10 | - | no threat model on a high/tier_zero application | application |
| `SCR-008` | penalty | -5 per repo | -10 | repository with no resolvable owner | repository |
| `SCR-009` | penalty | -5 per exception | - | expired exception still linked to a finding | exception |
| `SCR-010` | penalty | -7 per family | - | required control family is uncovered | control |
| **`SCR-EPSS`** | penalty | -15 (>=0.7) / -5 (0.3-0.7) | -30 | vulnerability has an EPSS score populated (requires `--epss-feed`) | vulnerability |
| **`SCR-KEV`** | penalty | -25 (internet-facing) / -10 (internal) | - | vulnerability flagged in CISA KEV (requires `--kev-feed`) | vulnerability |
| `SCR-BONUS-NO-CRIT` | bonus | +5 | shares the +15 cap | no open critical findings (outside active exceptions) | application |
| `SCR-BONUS-SBOM` | bonus | +3 | shares the +15 cap | at least one pipeline produces an SBOM | application |
| `SCR-BONUS-TM` | bonus | +5 | shares the +15 cap | application has a threat model | application |
| `SCR-BONUS-COVERAGE` | bonus | +5 | shares the +15 cap | every required control family is covered | application |
| **`SCR-BONUS-NO-KEV`** | bonus | +5 | shares the +15 cap | KEV feed ran and no KEV-listed CVE is reachable from the application | application |
| **`SCR-BONUS-VEX`** | bonus | +2 per suppressed vuln | shares the +15 cap | winning VEX statement for the application is `not_affected` or `fixed` | vex |

Rules in **bold** were added in 0.2.0/0.3.0.

## Finding status

`SCR-001`, `SCR-002` and `SCR-BONUS-NO-CRIT` read each finding's `finding_status`. A finding covered by an active exception whose `expires_at` has not passed never counts, whatever its status. Otherwise:

| Status | Counted |
| --- | --- |
| `open`, `triaged`, `in_progress` | yes |
| `accepted_risk` | yes. The status alone is a claim anyone producing the scan can make; the active exception in `controls/exceptions.yaml` is the recorded decision. `validate` and `ingest` raise an `accepted-risk-without-exception` warning for each such finding |
| `false_positive` | no |
| `resolved` | no |

The risk views apply the same status test. `critical-findings-without-control`, `posture-by-application`, `secrets-active-in-default-branch`, `iac-misconfig-in-internet-facing` and the report's open critical findings leave out `resolved` and `false_positive` findings, and an `accepted_risk` finding an active exception covers. `critical-findings-without-control` also leaves out any finding under an active exception, as the score does. The gate's `max_severity` rule, with its default `finding_status: open`, counts an `accepted_risk` finding no active exception covers as open.

## VEX suppression

A VEX statement (CycloneDX VEX 1.5 or OpenVEX) speaks about a vulnerability in a product, and optionally in one component of it. The scorer applies it to a dependency of an application only when both hold:

- **Product.** The statement's product is that application. The product is `product_id` (CycloneDX VEX: the `application_id` entry of `metadata.properties`, else `metadata.component` `bom-ref`, else its `name`), or `affected_target_id` when it names an application (an OpenVEX `products` entry such as `app:payments-api`). It matches an application by id or by name.
- **Component.** When `affected_target_id` (CycloneDX `affects[0].ref`, OpenVEX `products[0]`) names something other than an application, it must be the dependency's purl or id.

A statement with no catalogued product falls in one of two cases, and `validate` / `ingest` warn `vex-statement-unscoped` about both:

- **It names no product** (no `product_id`, and a target that is not an application), or its product is the very component it names (`product_id` equal to `affected_target_id`, as in a supplier's VEX about its own package). It applies wherever the vulnerability is, still restricted to its component if it names one. The warning is raised when such a statement is `not_affected` or `fixed`.
- **It names a product no application matches** by id or name: a purl or UUID `bom-ref`, a bare component name, another spelling of an application id, a typo. It applies to no application, whatever its state, since applying it everywhere would let one product's statement clear the vulnerability in another. Give the document the application's id (the `application_id` property, or a `bom-ref` or `name` equal to the application's id or name) to scope it.

When the latest statement that applies is `not_affected` or `fixed`, the scorer:

1. Skips `SCR-003`, `SCR-004`, `SCR-EPSS`, `SCR-KEV` penalties tied to that vulnerability in that dependency.
2. Emits one `SCR-BONUS-VEX` (+2) per vulnerability and application, with evidence `{vex_state, issuer, vex_format}`.

Resolution is **last-wins** among the statements that apply: the one with the highest `issued_at` wins; ties break by `issuer` alphabetically. Ingest links the latest statement per vulnerability, product and target, so statements about two products both stand, including one VEX file per product that each list the same CVE. A CycloneDX VEX statement gets the id `vex:cdx:<file name>:<vulnerability>:<index>`, and an OpenVEX statement without an `@id` gets `vex:openvex:<file name>:<vulnerability>:<index>`, so ids from two files never collide. An OpenVEX statement keeps its own `@id`; when two statements share one, `validate` / `ingest` warn `vex-duplicate-id` and ingest only the first, in file name order. The `vex-suppressed-vulnerabilities` query lists a statement by the same rule: only where it is the latest that applies to a dependency of some application, and clears it there.

In the demo workspace, `vex/marketing-site.vex.json` (product `app:marketing-site`, component `pkg:npm/jquery@3.5.0`) declares CVE-2020-11023 `not_affected`, and only the Marketing Site gets its `SCR-BONUS-VEX`.

## Capped penalties

Rules with negative caps (`SCR-001`, `SCR-002`, `SCR-003`, `SCR-004`, `SCR-008`, `SCR-EPSS`) go through `apply_capped_penalty(state, penalty, cap)`:

- `state` is a `PenaltyAccumulator` that tracks how much has been spent.
- Each call subtracts at most the remaining budget.
- When the cap is reached, subsequent calls return `None` (rule skipped).

This avoids "every finding worth -20 dominates the score" — once `SCR-001` consumes 40 points worth of crits, the next crit is invisible to the rule but still surfaces in queries.

## Grades and clamps

The final score is `base + applied_positive + raw_negative`, clamped to `[0, 100]`:

```python
def score(self) -> int:
    return max(0, min(100, self.base + self.applied_positive() + self.raw_negative()))
```

`applied_positive` = `min(sum(positive_factors), bonus_cap)`. Negative factors are summed verbatim — caps already happen inside `apply_capped_penalty` at rule level.

Grade mapping:

| Score | Grade |
| --- | --- |
| 90 - 100 | A |
| 75 - 89 | B |
| 60 - 74 | C |
| 45 - 59 | D |
| 0 - 44 | F |

## Known limitations

These are tracked in [`ROADMAP.md`](ROADMAP.md); none is silent, but each can move a score:

- **A scanner CVE can count twice.** A Trivy, Grype or Dependabot vulnerability linked through `findings/sources.yaml` is a finding (`SCR-001`/`SCR-002`). When the same vulnerability also attaches to a dependency from the SBOM, it is penalised again as a dependency vulnerability (`SCR-003`/`SCR-004`). Cross-tool de-duplication will remove the second count.
- **Trivy dependencies rarely match the SBOM.** The Trivy parser keys dependencies as `dep:trivy:<package>@<version>`, which matches an SBOM dependency only when the package name is a purl, so most Trivy vulnerabilities attach to the finding and not to a dependency.
- **IaC findings from Trivy.** `iac-misconfig-in-internet-facing` expects an IaC tool name; Trivy findings carry `tool = trivy`, and the Trivy parser does not read `Misconfigurations`, so the query does not see Trivy IaC results.
- **Scanner links are per file.** `findings/sources.yaml` links a whole scanner report to one application or repository. A report covering several repositories cannot be split; split the report or use SARIF, which links per result.

## Plugin rules

Third-party scoring rules registered under the `appsec_kg.scoring_rules` entry-point group run after the built-in rules, as callables `(graph, app, score) -> None` that append to `score.positive_factors` or `score.negative_factors`. `ScoringService` discovers them once, when it is created, in `(distribution, name)` order.

- Every score carries `plugins_applied`: the names of the rules that ran on it, in order. It is `[]` when no rule is installed, so `score --format json` has the key either way.
- A rule that raises is logged as a `scoring_plugin_failed` warning with its `name`, `dist`, the `application_id` and the error, and the factors it added or removed on that score are put back as they were. It is not listed in `plugins_applied`, and scoring carries on.
- A rule whose entry point fails to import is logged as `plugin_load_failed` and never runs.

## Tuning the weights

Every weight, cap, bonus, EPSS threshold and required control family in the tables above can be overridden with a YAML file passed through the global `--config` option:

```bash
appsec-kg --config ./appsec-kg.config.yaml score ./build/graph.json
```

```yaml
version: "1.0"
scoring:
  base: 100
  weights:
    penalty_critical_finding: -25   # penalties are <= 0
  caps:
    cap_critical_findings: -50      # caps are <= 0
  bonuses:
    bonus_cap: 10                   # bonuses are >= 0
  epss_thresholds:
    high: 0.8                       # medium must not be above high
    medium: 0.4
  required_control_families:        # must list all four criticalities
    tier_zero: [SAST, SCA, Secrets, ThreatModel]
    high: [SAST, SCA, Secrets, ThreatModel]
    medium: [SAST, SCA]
    low: [SAST]
```

Any key left out keeps its default, and the defaults are the model described on this page: without `--config`, or with a file that sets nothing, every score and every output is unchanged. The schema is `appsec_kg.domain.config.AppSecKgConfig` (unknown keys are refused). The option applies to every command that computes a score: `score`, `report`, `export`, `badge`, `explain`, `gate` and `diff` (both sides of a diff are scored with the same file, and its EPSS regression bands use the configured thresholds).

A config path that does not exist, invalid YAML, a YAML alias, or a value outside its range is a `CONFIG_ERROR` (exit 2), never a silent fallback to the defaults. The file is read with the same limits as workspace input.

The queries `control-coverage` and `coverage-by-team` still measure coverage against the built-in required families, not the configured ones.

## Demo workspace scores

Run `appsec-kg score ./build/graph.json` against `examples/demo-workspace/` to see the rules fire. The golden snapshot in `tests/fixtures/golden/posture-scores.json` pins the expected breakdown.
