"""Parser for controls / policies / exceptions YAML files."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from appsec_kg.domain.entities import Control, ExceptionRecord, Policy
from appsec_kg.domain.enums import Criticality, ExceptionStatus
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    input_errors_as_parse_error,
    load_yaml,
    make_provenance,
    parse_bool,
    parse_datetime,
    parse_optional_datetime,
    parser_entrypoint,
)


@parser_entrypoint
def parse_policies(path: Path, *, ingested_at: datetime, source_path: str) -> list[Policy]:
    data = load_yaml(path)
    entries = data.get("policies") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'policies' must be a list")
    provenance = make_provenance(
        "controls.policies.yaml", "controls_parser", source_path, ingested_at
    )
    policies: list[Policy] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: policies[{idx}] must be a mapping")
        with input_errors_as_parse_error(path, f"policies[{idx}].required_for"):
            required_for = [Criticality(value) for value in (entry.get("required_for") or [])]
        with input_errors_as_parse_error(path, f"policies[{idx}]"):
            policy = Policy(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                framework=entry.get("framework"),
                required_for=required_for,
                provenance=provenance,
            )
        policies.append(policy)
    return policies


@parser_entrypoint
def parse_controls(path: Path, *, ingested_at: datetime, source_path: str) -> list[Control]:
    data = load_yaml(path)
    entries = data.get("controls") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'controls' must be a list")
    provenance = make_provenance(
        "controls.controls.yaml", "controls_parser", source_path, ingested_at
    )
    controls: list[Control] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: controls[{idx}] must be a mapping")
        with input_errors_as_parse_error(path, f"controls[{idx}]"):
            control = Control(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                control_family=entry["control_family"],
                enforced=parse_bool(entry, "enforced", True, path, f"controls[{idx}]"),
                policy_ids=list(entry.get("policy_ids") or []),
                covers_application_ids=list(entry.get("covers_application_ids") or []),
                provenance=provenance,
            )
        controls.append(control)
    return controls


@parser_entrypoint
def parse_exceptions(
    path: Path, *, ingested_at: datetime, source_path: str
) -> list[ExceptionRecord]:
    data = load_yaml(path)
    entries = data.get("exceptions") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'exceptions' must be a list")
    provenance = make_provenance(
        "controls.exceptions.yaml", "controls_parser", source_path, ingested_at
    )
    exceptions: list[ExceptionRecord] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: exceptions[{idx}] must be a mapping")
        with input_errors_as_parse_error(path, f"exceptions[{idx}].exception_status"):
            status = ExceptionStatus(entry.get("exception_status", "active"))
        with input_errors_as_parse_error(path, f"exceptions[{idx}]"):
            exception = ExceptionRecord(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                exception_status=status,
                expires_at=parse_optional_datetime(entry.get("expires_at"), "expires_at", path),
                approver=entry.get("approver"),
                reason=entry.get("reason"),
                finding_ids=list(entry.get("finding_ids") or []),
                control_ids=list(entry.get("control_ids") or []),
                provenance=provenance,
            )
        exceptions.append(exception)
    return exceptions
