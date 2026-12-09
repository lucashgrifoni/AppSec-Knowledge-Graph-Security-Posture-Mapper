"""GraphService: build, persist and load the in-memory knowledge graph."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

from appsec_kg.application.parse_result import ParsedBundle
from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.graph.networkx_graph import (
    SecurityGraph,
    build_graph_from_bundle,
    graph_metadata_from_bundle,
)
from appsec_kg.infrastructure.parsers._common import read_input_text, reject_unpaired_surrogates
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
        return SecurityGraph.from_dict(self._read_payload(path), source=path)

    def load_with_metadata(self, path: Path) -> tuple[SecurityGraph, dict[str, Any]]:
        payload = self._read_payload(path)
        return SecurityGraph.from_dict(payload, source=path), payload.get("metadata") or {}

    @staticmethod
    def _read_payload(path: Path) -> dict[str, Any]:
        """Read and shape-check a graph.json, failing with a stable error code.

        Without this, a truncated or unrelated JSON file reached `from_dict` and
        surfaced as a raw `JSONDecodeError`/`AttributeError` traceback with exit 1 -
        which CI reads as "regression detected" rather than "bad input".
        """
        raw = read_input_text(path)
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ParseError(
                f"{path} is not valid JSON: {exc}",
                hint="Regenerate it with `appsec-kg ingest <workspace> --out <path>`.",
            ) from exc
        except (ValueError, RecursionError) as exc:
            # The decoder raises these, not JSONDecodeError, for an integer over Python's
            # 4300-digit limit and for nesting deeper than the interpreter recurses. Their
            # messages are fixed text: nothing from the file is echoed.
            raise ParseError(
                f"{path} is not valid JSON: {type(exc).__name__}: {exc}",
                hint="Regenerate it with `appsec-kg ingest <workspace> --out <path>`.",
            ) from exc
        reject_unpaired_surrogates(path, raw, payload)
        if not isinstance(payload, dict):
            raise ParseError(
                f"{path} is not an appsec-kg graph: expected a JSON object, "
                f"got {type(payload).__name__}.",
                hint="Regenerate it with `appsec-kg ingest <workspace> --out <path>`.",
            )
        for key in ("nodes", "edges"):
            value = payload.get(key)
            if value is not None and not isinstance(value, list):
                raise ParseError(
                    f"{path} is not an appsec-kg graph: {key!r} must be a list, "
                    f"got {type(value).__name__}.",
                    hint="Regenerate it with `appsec-kg ingest <workspace> --out <path>`.",
                )
        if "nodes" not in payload and "edges" not in payload:
            raise ParseError(
                f"{path} is not an appsec-kg graph: no 'nodes' or 'edges' key.",
                hint="Regenerate it with `appsec-kg ingest <workspace> --out <path>`.",
            )
        return payload
