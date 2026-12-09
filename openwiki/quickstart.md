---
type: "quickstart"
title: "AppSec knowledge graph"
description: "Navigate file-based ingestion, explainable posture scoring and policy/query outputs."
tags: ["aspm","graph","cli"]
sources:
  - id: openwiki-source-05ccef8d4cf1698187f20464
    resource: repo://pyproject.toml
  - id: openwiki-source-f2d5f9e8d533325720f65aa0
    resource: repo://src/appsec_kg/application/ingest_service.py
generated: { by: "codex", at: "2026-12-09T13:03:12.797Z" }
verified:
  - by: openwiki/0.7.2
    at: 2026-12-09T13:03:12.797Z
---

# AppSec knowledge graph

The `appsec-kg` package requires Python 3.12 or newer. Its CLI routes workspace ingestion, graph persistence, queries, posture reports and gates ([package metadata](../pyproject.toml#L5-L10), [entrypoint](../pyproject.toml#L47-L48)). The graph is evidence derived from supplied catalog and scanner files; it is not proof of full inventory or current deployed security state.

## Choose a task

| Task | Page |
|---|---|
| Trace files, optional feeds and derived relationships into graph.json | [Ingestion and graph lifecycle](architecture/ingestion-and-graph.md) |
| Interpret score factors, caps and configuration limits | [Posture scoring](concepts/posture-scoring.md) |
| Apply named queries and policy thresholds | [Queries and gates](workflows/queries-and-gates.md) |
| Maintain this source-linked documentation | [OpenWiki setup](../docs/openwiki.md) |

Use the [README](../README.md) and example workspace for installation and CLI usage. Preserve the project's maintenance scope: this integration adds documentation and does not change ingestion or scoring contracts.
