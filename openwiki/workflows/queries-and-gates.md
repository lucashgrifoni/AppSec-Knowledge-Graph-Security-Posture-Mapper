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
  - id: openwiki-source-0314cc1a3cc11a8e5fb39487
    resource: repo://src/appsec_kg/domain/gate_policy.py
  - id: openwiki-source-71b31ade8045988360bcc6fd
    resource: repo://src/appsec_kg/presentation/cli.py
generated: { by: "codex", at: "2026-12-09T13:21:09.010Z" }
verified:
  - by: openwiki/0.7.2
    at: 2026-12-09T13:21:09.010Z
---

# Graph queries and policy gates

## Named query ownership

`QueryService` resolves a built-in name first, then searches the union of available plugin definitions. An unknown name raises `UnknownQueryError` listing the valid names; a resolved definition runs against the graph and returns rows with its definition ([query service](../../src/appsec_kg/application/query_service.py#L85-L106)). JSON, Markdown, CSV and table formatting are separate result surfaces. A query result is bounded by the loaded graph rather than a live external inventory.

## Gate policy is a separate decision

The policy contract accepts query_max, min_score, max_severity and policy_coverage_min rules, and refuses unknown keys ([policy model](../../src/appsec_kg/domain/gate_policy.py#L13-L80)). The evaluator fails closed: a graph with no entities or a policy with no rules raises instead of passing, unless the caller opts into an empty graph. It then dispatches each rule and passes only when every rule result passes; an unsupported type produces a failed rule result ([evaluation](../../src/appsec_kg/application/gate_service.py#L266-L341)).

For max_severity, the configured severity is the highest allowed level. Findings strictly above it fail, filtered to the requested status (open by default, which also takes accepted_risk findings with no active exception). Findings under an active exception are reported but not counted. A high cap therefore permits high findings while rejecting critical ones, unlike a fail-on-high threshold ([severity evaluation](../../src/appsec_kg/application/gate_service.py#L423-L478)).

The CLI turns the result into exit codes: 1 when the policy was evaluated and violated, 2 for a missing or invalid policy, and 3 when nothing could be evaluated ([exit codes](../../src/appsec_kg/presentation/cli.py#L77-L82), [violation](../../src/appsec_kg/presentation/cli.py#L1029-L1030)). Reports and SARIF describe this policy result; they do not remediate the findings.

Return to [quickstart](../quickstart.md) to choose a workflow or [scoring](../concepts/posture-scoring.md) to interpret score evidence.
