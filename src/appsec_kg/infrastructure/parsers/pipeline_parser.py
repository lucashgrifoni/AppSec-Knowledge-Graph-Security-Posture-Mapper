"""Parser for pipelines.yaml."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from appsec_kg.domain.entities import Pipeline
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    load_yaml,
    make_provenance,
    parse_datetime,
    parse_optional_datetime,
)


def parse_pipelines(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> list[Pipeline]:
    data = load_yaml(path)
    entries = data.get("pipelines") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'pipelines' must be a list")
    provenance = make_provenance("pipelines.yaml", "pipeline_parser", source_path, ingested_at)
    pipelines: list[Pipeline] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: pipelines[{idx}] must be a mapping")
        try:
            pipeline = Pipeline(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                repository_id=entry["repository_id"],
                platform=entry["platform"],
                has_sbom=bool(entry.get("has_sbom", False)),
                has_code_scanning=bool(entry.get("has_code_scanning", False)),
                has_secret_scanning=bool(entry.get("has_secret_scanning", False)),
                last_run_at=parse_optional_datetime(entry.get("last_run_at"), "last_run_at", path),
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: pipelines[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        pipelines.append(pipeline)
    return pipelines
