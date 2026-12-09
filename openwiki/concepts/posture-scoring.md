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
  - id: openwiki-source-71b31ade8045988360bcc6fd
    resource: repo://src/appsec_kg/presentation/cli.py
generated: { by: "codex", at: "2026-12-09T13:21:09.010Z" }
verified:
  - by: openwiki/0.7.2
    at: 2026-12-09T13:21:09.010Z
---

# Posture score and explanation

## Score is an explainable calculation

`ApplicationScore` sums base plus capped positive factors and negative factors, then clamps the result to 0-100. Grades use thresholds 90/75/60/45 for A/B/C/D, with F below 45. Serialization retains factor rule IDs, descriptions, impacts, related entities, evidence and the names of plugin rules that ran ([score model](../../src/appsec_kg/domain/scoring.py#L76-L148)). A high score describes this rubric and the supplied graph; it does not certify application security.

## ScoringService applies the implemented rules

The service takes an optional `ScoringConfig` and uses `ScoringConfig()` when none is given. Each application score starts from the configured base and bonus cap; the service then applies finding, dependency, EPSS, KEV, pipeline, threat-model, ownership, exception and control-coverage rules, then plugin scoring rules. Scores are ordered worst-first with application ID as the tie-breaker ([service](../../src/appsec_kg/application/scoring_service.py#L128-L177)). Optional enrichment changes the graph inputs those rules see.

## Configuration

The defaults of `ScoringConfig` are the built-in model: weights, caps, bonuses, EPSS thresholds and required control families ([configuration](../../src/appsec_kg/domain/config.py#L1-L12)). The CLI passes a configuration through the global `--config` option; a missing file is a `CONFIG_ERROR`, exit 2, and never a silent fallback to the defaults ([CLI loader](../../src/appsec_kg/presentation/cli.py#L103-L117)). Without `--config` every score is the built-in one.

Follow the existing scoring guide and property tests before changing arithmetic. See [queries and gates](../workflows/queries-and-gates.md) for how scores participate in a separate policy decision.
