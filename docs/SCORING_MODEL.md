# Scoring Model

The scoring engine produces **one score per application**, each auditable down to the rule that moved the needle. Every factor carries a `rule_id`, a human description, the impact on the score, the related entity and (where available) the evidence source path.

## Algorithm

1. Start from `SCORING_BASE = 100`.
2. Apply **penalties** (negative factors). Each family (critical findings, high findings, critical internet-facing deps, high deps, repo-without-owner) has its own internal cap so a single category cannot wipe out the whole score.
3. Apply **bonuses** (positive factors), but cap total applied bonus at `BONUS_CAP = 15` so good hygiene cannot mask neglect.
4. Clamp to `[0, 100]`.
5. Map to a letter grade.

### Grade thresholds

| Grade | Score |
| --- | --- |
| A | >= 90 |
| B | 75 - 89 |
| C | 60 - 74 |
| D | 45 - 59 |
| F | < 45 |

## Rules catalog

### Penalties (negative factors)

| Rule | Trigger | Impact | Family cap |
| --- | --- | --- | --- |
| `SCR-001` | Open critical finding without an **active** exception | -20 | -40 |
| `SCR-002` | Open high finding | -8 | -24 |
| `SCR-003` | Critical dependency CVE on an **internet-facing** app | -15 | -30 |
| `SCR-004` | High dependency CVE | -5 | -15 |
| `SCR-005` | Pipeline ships without an SBOM while app is high/tier_zero | -10 | - |
| `SCR-006` | Pipeline has no code scanning | -8 | - |
| `SCR-007` | No threat model on a high/tier_zero application | -10 | - |
| `SCR-008` | Repository not linked to a resolvable owner | -5 | -10 |
| `SCR-009` | Expired exception still on record for this app | -5 | - |
| `SCR-010` | Missing required control family for the app's criticality | -7 per family | - |

### Bonuses (positive factors)

| Rule | Trigger | Impact |
| --- | --- | --- |
| `SCR-BONUS-TM` | Threat model attached | +5 |
| `SCR-BONUS-SBOM` | At least one pipeline produces an SBOM | +3 |
| `SCR-BONUS-COVERAGE` | All required control families covered | +5 |
| `SCR-BONUS-NO-CRIT` | No open critical findings (outside active exceptions) | +5 |

Total applied bonus is capped at **+15**. Raw bonus is still reported so the cap is transparent.

## Required control families per criticality

| Criticality | Required families |
| --- | --- |
| `low` | SAST |
| `medium` | SAST, SCA |
| `high`, `tier_zero` | SAST, SCA, Secrets, ThreatModel |

## Determinism

Scoring is deterministic: the same input graph produces the same factors in the same order, with the same impacts. Tests pin `now` so the expired-exception rule is reproducible across machines.

## CLI

```bash
appsec-kg score ./build/graph.json --by application --format table
appsec-kg score ./build/graph.json --by application --format json
appsec-kg score ./build/graph.json --by application --format markdown --out ./reports/posture-score.md
```
