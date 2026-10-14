---
type: "concept"
title: "Posture score and explanation"
description: "Interpret base values, capped positive factors, negative factors and configuration that remains unwired."
tags: ["scoring","posture","explanations"]
verified:
  - by: openwiki/0.7.2
    at: 2026-10-14T19:45:00.123Z
sources:
  - id: openwiki-source-8bd3cb9f8da1d4a9b155e1d6
    resource: repo://src/appsec_kg/application/scoring_service.py
  - id: openwiki-source-5a096b7e367038bce62d7d6d
    resource: repo://src/appsec_kg/domain/config.py
  - id: openwiki-source-b019a7c693ed2a7ce70f4a76
    resource: repo://src/appsec_kg/domain/scoring.py
generated: { by: "codex", at: "2026-10-14T19:35:46.807Z" }
---

# Posture score and explanation

## Score is an explainable calculation

`ApplicationScore` sums base plus capped positive factors and negative factors, then clamps the result to0–100. Grades use thresholds90/75/60/45 for A/B/C/D, with F below45. Serialization retains factor rule IDs, descriptions, impacts, related entities and evidence ([score model](../../src/appsec_kg/domain/scoring.py#L29-L88)). A high score describes this rubric and the supplied graph; it does not certify application security.

## ScoringService applies the implemented rules

The service constructs an application score with the imported base and bonus cap, applies finding, dependency, EPSS, KEV, pipeline, threat-model, ownership, exception and control-coverage rules, then plugin scoring rules. Scores are ordered worst-first with application ID as the tie-breaker ([service](../../src/appsec_kg/application/scoring_service.py#L159-L193)). Optional enrichment changes the graph inputs those rules see.

The external configuration schema/loader exists, but the scorer does not automatically use it to override the hardcoded defaults. Preserve that implemented-versus-backlog distinction when editing a configuration file ([configuration limit](../../src/appsec_kg/domain/config.py#L1-L12), [score initialization](../../src/appsec_kg/application/scoring_service.py#L171-L193)).

Follow the existing scoring guide and property tests before changing arithmetic. See [queries and gates](../workflows/queries-and-gates.md) for how scores participate in a separate policy decision.
