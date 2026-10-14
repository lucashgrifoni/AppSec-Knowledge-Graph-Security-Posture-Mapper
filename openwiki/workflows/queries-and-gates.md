---
type: "workflow"
title: "Graph queries and policy gates"
description: "Understand built-in/plugin query lookup and the policy meaning of strictly-above severity thresholds."
tags: ["queries","gates","policy"]
sources:
  - id: openwiki-source-5c7099effb25bb1f413c9a21
    resource: repo://src/appsec_kg/application/gate_service.py
  - id: openwiki-source-0a35769ab686d9e6ac01ebb5
    resource: repo://src/appsec_kg/application/query_service.py
generated: { by: "codex", at: "2026-10-14T19:45:00.123Z" }
verified:
  - by: openwiki/0.7.2
    at: 2026-10-14T23:18:13.641Z
---

# Graph queries and policy gates

## Named query ownership

`QueryService` resolves a built-in name first, then searches the union of available plugin definitions. An unknown name raises a typed error; a resolved definition runs against the graph and returns rows with its definition. JSON, Markdown, CSV and table formatting are separate result surfaces ([query service](../../src/appsec_kg/application/query_service.py)). A query result is bounded by the loaded graph rather than a live external inventory.

## Gate policy is a separate decision

The policy contract accepts query_max, min_score, max_severity and policy_coverage_min rules. The evaluator dispatches each type and requires all rule results to pass; unsupported types produce a failed rule result ([policy model](../../src/appsec_kg/domain/gate_policy.py#L13-L65), [evaluation](../../src/appsec_kg/application/gate_service.py#L168-L197)).

For max_severity, the configured severity is the highest allowed level. Findings strictly above it fail, filtered to the requested status (open by default). A high cap therefore permits high findings while rejecting critical ones, unlike a fail-on-high threshold ([severity evaluation](../../src/appsec_kg/application/gate_service.py#L257-L285)). Reports and SARIF describe this policy result; they do not remediate the findings.

Return to [quickstart](../quickstart.md) to choose a workflow or [scoring](../concepts/posture-scoring.md) to interpret score evidence.
