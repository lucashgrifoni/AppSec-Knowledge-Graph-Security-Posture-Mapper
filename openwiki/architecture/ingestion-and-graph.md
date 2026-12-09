---
type: "architecture"
title: "Ingestion and graph lifecycle"
description: "Trace ordered enrichment, nonfatal integrity records and graph serialization ownership."
tags: ["ingestion","provenance","graph"]
verified:
  - by: openwiki/0.7.2
    at: 2026-12-09T13:03:12.797Z
sources:
  - id: openwiki-source-5fa22a8579c7b1328936182e
    resource: repo://src/appsec_kg/application/graph_service.py
  - id: openwiki-source-f2d5f9e8d533325720f65aa0
    resource: repo://src/appsec_kg/application/ingest_service.py
  - id: openwiki-source-98c0176b46a7802e94bcf5e2
    resource: repo://src/appsec_kg/domain/entities.py
generated: { by: "codex", at: "2026-12-09T13:03:12.797Z" }
---

# Ingestion and graph lifecycle

## IngestService owns phase ordering

`IngestService.ingest` refuses a workspace path that is not a directory. It then loads catalog, pipelines, SARIF, SBOM/SPDX, OSV and scanner inputs, records a warning when the workspace has no findings source, and loads VEX. Optional EPSS/KEV enrichment follows those loads. It then loads controls, optional OpenCRE enrichment and releases, derives relationships and runs nonfatal cross-reference validation. Relationship IDs are sorted before returning the bundle ([pipeline](../../src/appsec_kg/application/ingest_service.py#L57-L118)). Feed-file inputs describe the supplied snapshot, not a fresh network observation.

## GraphService owns persistence

`GraphService.build` constructs the in-memory graph from the parsed bundle. Export optionally adds bundle/workspace metadata, creates the output directory and serializes the graph to JSON. Load reads the file through the size-limited input reader and refuses invalid JSON, or a document that is not a JSON object, with a `ParseError`; the metadata-aware loader returns both graph and metadata ([graph service](../../src/appsec_kg/application/graph_service.py#L23-L95)). Keep parser issues and provenance alongside the artifact when interpreting the graph.

Provenance describes source, optional source path, ingestion time and parser identity. The domain model uses a strict provenance object to carry that record ([provenance model](../../src/appsec_kg/domain/entities.py#L31-L63)). A parser timestamp establishes ingestion time; it does not establish when an external scanner actually ran.

Continue with [scoring](../concepts/posture-scoring.md) or [queries and gates](../workflows/queries-and-gates.md).
