---
type: "concept"
title: "Posture score and explanation"
description: "Interpret base values, capped positive factors, negative factors and configuration that remains unwired."
tags: ["scoring","posture","explanations"]
sources:
  - id: openwiki-source-8bd3cb9f8da1d4a9b155e1d6
    resource: repo://src/appsec_kg/application/scoring_service.py
  - id: openwiki-source-5a096b7e367038bce62d7d6d
    resource: repo://src/appsec_kg/domain/config.py
  - id: openwiki-source-b019a7c693ed2a7ce70f4a76
    resource: repo://src/appsec_kg/domain/scoring.py
generated: { by: "codex", at: "2026-12-09T13:03:12.797Z" }
verified:
  - by: openwiki/0.7.2
    at: 2026-12-09T13:03:12.797Z
---

# Posture score and explanation

## Score is an explainable calculation

`ApplicationScore` sums base plus capped positive factors and negative factors, then clamps the result to 0-100. Grades use thresholds 90/75/60/45 for A/B/C/D, with F below 45. Serialization retains factor rule IDs, descriptions, impacts, related entities, evidence and the names of plugin rules that ran ([score model](../../src/appsec_kg/domain/scoring.py#L76-L148)). A high score describes this rubric and the supplied graph; it does not certify application security.

## ScoringService applies the implemented rules

The service builds each application score with the module defaults `SCORING_BASE` (100) and `BONUS_CAP` (15), applies finding, dependency, EPSS, KEV, pipeline, threat-model, ownership, exception and control-coverage rules, then plugin scoring rules. Scores are ordered worst-first with application ID as the tie-breaker ([service](../../src/appsec_kg/application/scoring_service.py#L164-L206), [defaults](../../src/appsec_kg/domain/scoring.py#L185-L186)). Optional enrichment changes the graph inputs those rules see.

The external configuration schema and loader exist, but on this branch the scorer does not use them to override the built-in defaults. Preserve that implemented-versus-backlog distinction when editing a configuration file ([configuration limit](../../src/appsec_kg/domain/config.py#L1-L12)).

Follow the existing scoring guide and property tests before changing arithmetic. See [queries and gates](../workflows/queries-and-gates.md) for how scores participate in a separate policy decision.
