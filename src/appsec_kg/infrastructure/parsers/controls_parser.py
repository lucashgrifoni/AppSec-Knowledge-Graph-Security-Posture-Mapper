"""Parser for controls / policies / exceptions YAML files."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from appsec_kg.domain.entities import Control, ExceptionRecord, Policy
from appsec_kg.domain.enums import Criticality, ExceptionStatus
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    load_yaml,
    make_provenance,
    parse_datetime,
    parse_optional_datetime,
)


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
        try:
            required_for = [Criticality(value) for value in (entry.get("required_for") or [])]
        except ValueError as exc:
            raise ParseError(f"{path}: policies[{idx}].required_for invalid: {exc}") from exc
        try:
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
        except KeyError as exc:
            raise ParseError(
                f"{path}: policies[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        policies.append(policy)
    return policies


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
        try:
            control = Control(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                control_family=entry["control_family"],
                enforced=bool(entry.get("enforced", True)),
                policy_ids=list(entry.get("policy_ids") or []),
                covers_application_ids=list(entry.get("covers_application_ids") or []),
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: controls[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        controls.append(control)
    return controls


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
        try:
            status = ExceptionStatus(entry.get("exception_status", "active"))
        except ValueError as exc:
            raise ParseError(f"{path}: exceptions[{idx}].exception_status invalid: {exc}") from exc
        try:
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
        except KeyError as exc:
            raise ParseError(
                f"{path}: exceptions[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        exceptions.append(exception)
    return exceptions
