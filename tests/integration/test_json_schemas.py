"""Validate that demo workspace and generated graph.json match the published schemas."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService

ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = ROOT / "schemas"
DEMO = ROOT / "examples" / "demo-workspace"


def _load_schema(name: str) -> dict:
    return json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))


def _build_registry() -> Registry:
    registry = Registry()
    for path in SCHEMA_DIR.glob("*.schema.json"):
        schema = json.loads(path.read_text(encoding="utf-8"))
        # Reference local schemas by their filename (relative to the directory).
        registry = registry.with_resource(
            uri=f"./{path.name}",
            resource=Resource.from_contents(schema),
        )
    return registry


def _validate(payload, schema: dict) -> None:
    registry = _build_registry()
    validator = Draft202012Validator(schema, registry=registry)
    errors = sorted(validator.iter_errors(payload), key=lambda e: list(e.path))
    if errors:
        first = errors[0]
        pytest.fail(f"schema validation failed at {list(first.path)}: {first.message}")


@pytest.mark.parametrize(
    ("yaml_path", "schema_file"),
    [
        ("catalog/applications.yaml", "applications.yaml.schema.json"),
        ("catalog/owners.yaml", "owners.yaml.schema.json"),
        ("catalog/repositories.yaml", "repositories.yaml.schema.json"),
        ("catalog/services.yaml", "services.yaml.schema.json"),
        ("pipelines/pipelines.yaml", "pipelines.yaml.schema.json"),
        ("controls/controls.yaml", "controls.yaml.schema.json"),
        ("controls/policies.yaml", "policies.yaml.schema.json"),
        ("controls/exceptions.yaml", "exceptions.yaml.schema.json"),
        ("releases/releases.yaml", "releases.yaml.schema.json"),
    ],
)
def test_demo_workspace_files_match_schema(yaml_path: str, schema_file: str) -> None:
    document = yaml.safe_load((DEMO / yaml_path).read_text(encoding="utf-8"))
    _validate(document, _load_schema(schema_file))


def test_generated_graph_json_matches_schema(tmp_path: Path) -> None:
    bundle = IngestService().ingest(DEMO)
    graph = GraphService().build(bundle)
    out = tmp_path / "graph.json"
    GraphService().export(
        graph,
        output_path=out,
        bundle=bundle,
        workspace_root=str(DEMO),
    )
    payload = json.loads(out.read_text(encoding="utf-8"))
    _validate(payload, _load_schema("graph.json.schema.json"))
