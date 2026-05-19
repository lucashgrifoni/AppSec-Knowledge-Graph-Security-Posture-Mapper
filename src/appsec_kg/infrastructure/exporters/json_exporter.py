"""JSON exporter: dump scores and the full graph as JSON files."""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph


def export_graph_json(source_graph_path: Path, output_path: Path) -> Path:
    """Copy the already-rendered ``graph.json`` to ``output_path``.

    The graph payload is the canonical contract; rendering it once is enough.
    """
    output_path.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source_graph_path, output_path)
    return output_path


def export_scores_json(
    graph: SecurityGraph,
    output_path: Path,
    *,
    scoring_service: ScoringService | None = None,
    now: datetime | None = None,
) -> Path:
    """Write a ``scores.json`` payload with one entry per application."""
    service = scoring_service or ScoringService(now=now)
    generated_at = (now or datetime.now(UTC)).astimezone(UTC).isoformat().replace("+00:00", "Z")
    payload: dict[str, Any] = {
        "schema_version": "1.0.0",
        "generated_at": generated_at,
        "scores": [score.to_dict() for score in service.score_applications(graph)],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return output_path


def export_queries_json(graph: SecurityGraph, output_path: Path) -> Path:
    """Write all catalog queries into a single JSON file under ``output_path``."""
    from appsec_kg.application.query_service import QueryService

    service = QueryService()
    payload = {
        "schema_version": "1.0.0",
        "generated_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
        "queries": [
            {
                "name": result.definition.name,
                "description": result.definition.description,
                "severity": result.definition.severity.value,
                "columns": result.definition.columns,
                "rows": result.rows,
            }
            for result in service.run_all(graph)
        ],
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    return output_path
