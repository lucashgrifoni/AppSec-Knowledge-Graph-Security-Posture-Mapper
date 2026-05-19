"""GraphService: build, persist and load the in-memory knowledge graph."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from appsec_kg.application.parse_result import ParsedBundle
from appsec_kg.infrastructure.graph.networkx_graph import (
    SecurityGraph,
    build_graph_from_bundle,
    graph_metadata_from_bundle,
)
from appsec_kg.observability import get_logger

_logger = get_logger("graph")


class GraphService:
    """Builds and serializes :class:`SecurityGraph` instances."""

    def build(self, bundle: ParsedBundle) -> SecurityGraph:
        start = time.perf_counter()
        graph = build_graph_from_bundle(bundle)
        _logger.info(
            "graph_built",
            duration_ms=int((time.perf_counter() - start) * 1000),
            nodes=len(graph.entities),
            edges=len(graph.relationships),
        )
        return graph

    def export(
        self,
        graph: SecurityGraph,
        *,
        output_path: Path,
        bundle: ParsedBundle | None = None,
        workspace_root: str | None = None,
    ) -> Path:
        metadata: dict[str, Any] = {}
        if bundle is not None and workspace_root is not None:
            metadata = graph_metadata_from_bundle(bundle, workspace_root=workspace_root)
        payload = graph.to_dict(metadata=metadata)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=False),
            encoding="utf-8",
        )
        return output_path

    def load(self, path: Path) -> SecurityGraph:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return SecurityGraph.from_dict(payload)

    def load_with_metadata(self, path: Path) -> tuple[SecurityGraph, dict[str, Any]]:
        payload = json.loads(path.read_text(encoding="utf-8"))
        return SecurityGraph.from_dict(payload), payload.get("metadata") or {}
