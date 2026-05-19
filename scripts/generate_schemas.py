"""Generate JSON Schema 2020-12 files from the appsec-kg Pydantic models.

Run with::

    python scripts/generate_schemas.py

The output lives under ``schemas/`` and is committed; re-running the script
must produce byte-identical files so CI can detect stale schemas.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from appsec_kg.domain.entities import (  # noqa: E402  (path inject above)
    Advisory,
    Application,
    Artifact,
    Attestation,
    Control,
    Dependency,
    EnvironmentEntity,
    Evidence,
    ExceptionRecord,
    Exploit,
    Exposure,
    Finding,
    Image,
    Layer,
    Owner,
    Pipeline,
    Policy,
    Provenance,
    Registry,
    Release,
    Repository,
    Sbom,
    Service,
    ThreatModel,
    VexStatement,
    Vulnerability,
)
from appsec_kg.domain.relationships import Relationship  # noqa: E402

SCHEMA_DIR = REPO_ROOT / "schemas"
SCHEMA_URI_BASE = "https://appsec-kg.dev/schemas"

ENTITY_CLASSES = [
    Provenance,
    Application,
    Repository,
    Service,
    Pipeline,
    Artifact,
    Dependency,
    Vulnerability,
    Finding,
    Owner,
    Control,
    Policy,
    ExceptionRecord,
    Release,
    Evidence,
    ThreatModel,
    EnvironmentEntity,
    Exposure,
    VexStatement,
    Sbom,
    Image,
    Layer,
    Registry,
    Attestation,
    Advisory,
    Exploit,
    Relationship,
]

WORKSPACE_FILES: dict[str, tuple[str, type[Any], tuple[str, ...]]] = {
    # filename: (top_key, related_entity_cls, also_allowed_top_keys)
    "applications.yaml.schema.json": ("applications", Application, ()),
    "owners.yaml.schema.json": ("owners", Owner, ()),
    "repositories.yaml.schema.json": ("repositories", Repository, ()),
    "services.yaml.schema.json": ("services", Service, ()),
    "pipelines.yaml.schema.json": ("pipelines", Pipeline, ()),
    "policies.yaml.schema.json": ("policies", Policy, ()),
    "controls.yaml.schema.json": ("controls", Control, ()),
    "exceptions.yaml.schema.json": ("exceptions", ExceptionRecord, ()),
    # releases.yaml also embeds threat_models in the demo workspace.
    "releases.yaml.schema.json": ("releases", Release, ("threat_models",)),
}


def _write(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _entity_schema(cls: type[Any]) -> dict[str, Any]:
    schema = cls.model_json_schema()
    schema["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    schema["$id"] = f"{SCHEMA_URI_BASE}/{cls.__name__}.schema.json"
    return schema


def _workspace_yaml_schema(
    top_key: str,
    entity_cls: type[Any],
    extra_top_keys: tuple[str, ...] = (),
) -> dict[str, Any]:
    """Workspace YAML inputs are *pre-ingest*: they don't carry parser-added fields
    (``provenance``, ``schema_version``). Schemas validate the file shape and
    require entity ``id`` + ``name`` + ``observed_at`` but otherwise stay loose.
    """
    item_schema = {
        "type": "object",
        "required": ["id", "name", "observed_at"],
        "properties": {
            "id": {"type": "string", "minLength": 1},
            "name": {"type": "string", "minLength": 1},
            "observed_at": {"type": "string", "format": "date-time"},
        },
        # Parser fills the rest at ingest time; allow anything here.
        "additionalProperties": True,
    }
    properties: dict[str, Any] = {
        top_key: {"type": "array", "items": item_schema},
    }
    for extra_key in extra_top_keys:
        properties[extra_key] = {"type": "array"}
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"{SCHEMA_URI_BASE}/{top_key}.yaml.schema.json",
        "title": f"{top_key}.yaml",
        "description": (
            f"Workspace input file. Top-level key {top_key!r} carries a list of "
            f"{entity_cls.__name__} entities. The companion entity schema "
            f"{entity_cls.__name__}.schema.json describes the post-ingest shape "
            "(after the parser adds `provenance`, `schema_version` and `kind`)."
        ),
        "type": "object",
        "additionalProperties": False,
        "required": [top_key],
        "properties": properties,
    }


def _graph_json_schema() -> dict[str, Any]:
    refs = [
        {"$ref": f"./{cls.__name__}.schema.json"}
        for cls in ENTITY_CLASSES
        if cls is not Relationship
    ]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": f"{SCHEMA_URI_BASE}/graph.json.schema.json",
        "title": "appsec-kg graph.json",
        "description": (
            "Deterministic export produced by `appsec-kg ingest`. Carries the schema "
            "version, generator metadata, validation issues, the typed node list, "
            "and the typed edge list."
        ),
        "type": "object",
        "additionalProperties": True,
        "required": ["schema_version", "nodes", "edges"],
        "properties": {
            "schema_version": {"type": "string", "pattern": r"^\d+\.\d+\.\d+$"},
            "domain_schema_version": {"type": "string"},
            "generated_at": {"type": "string", "format": "date-time"},
            "generator": {"type": "object"},
            "metadata": {"type": "object"},
            "nodes": {
                "type": "array",
                "items": {"oneOf": refs},
            },
            "edges": {
                "type": "array",
                "items": {"$ref": "./Relationship.schema.json"},
            },
        },
    }


def main() -> None:
    SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    for cls in ENTITY_CLASSES:
        _write(SCHEMA_DIR / f"{cls.__name__}.schema.json", _entity_schema(cls))
    for filename, (top_key, entity_cls, extras) in WORKSPACE_FILES.items():
        _write(
            SCHEMA_DIR / filename,
            _workspace_yaml_schema(top_key, entity_cls, extras),
        )
    _write(SCHEMA_DIR / "graph.json.schema.json", _graph_json_schema())
    print(f"wrote {len(ENTITY_CLASSES) + len(WORKSPACE_FILES) + 1} schemas to {SCHEMA_DIR}")


if __name__ == "__main__":
    main()
