"""Parser for catalog YAML files: applications, owners, repositories, services."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any

from appsec_kg.domain.entities import Application, Owner, Repository, Service
from appsec_kg.domain.enums import Criticality, Environment, ExposureType
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    load_yaml,
    make_provenance,
    parse_datetime,
    parse_optional_datetime,
)


def parse_owners(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> list[Owner]:
    data = load_yaml(path)
    entries = data.get("owners") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'owners' must be a list")
    provenance = make_provenance("catalog.owners.yaml", "catalog_parser", source_path, ingested_at)
    owners: list[Owner] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: owners[{idx}] must be a mapping")
        try:
            owner = Owner(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                team=entry["team"],
                contact=entry.get("contact"),
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: owners[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        owners.append(owner)
    return owners


def _as_enum(value: Any, enum_cls: type, field_name: str, path: Path):
    if value is None:
        return None
    try:
        return enum_cls(value)
    except ValueError as exc:
        allowed = ", ".join(m.value for m in enum_cls)
        raise ParseError(
            f"{path}: field {field_name!r} has invalid value {value!r}. Allowed: {allowed}"
        ) from exc


def parse_applications(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> list[Application]:
    data = load_yaml(path)
    entries = data.get("applications") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'applications' must be a list")
    provenance = make_provenance(
        "catalog.applications.yaml", "catalog_parser", source_path, ingested_at
    )
    apps: list[Application] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: applications[{idx}] must be a mapping")
        try:
            criticality = _as_enum(
                entry.get("criticality", "medium"), Criticality, "criticality", path
            )
            exposure = _as_enum(entry.get("exposure", "internal"), ExposureType, "exposure", path)
            environments = [
                _as_enum(env, Environment, "environments[*]", path)
                for env in (entry.get("environments") or [])
            ]
            app = Application(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                criticality=criticality,
                owner_id=entry.get("owner_id"),
                business_unit=entry.get("business_unit"),
                environments=environments,
                exposure=exposure,
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: applications[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        apps.append(app)
    return apps


def parse_repositories(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> list[Repository]:
    data = load_yaml(path)
    entries = data.get("repositories") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'repositories' must be a list")
    provenance = make_provenance(
        "catalog.repositories.yaml", "catalog_parser", source_path, ingested_at
    )
    repos: list[Repository] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: repositories[{idx}] must be a mapping")
        try:
            repo = Repository(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                url=entry.get("url"),
                default_branch=entry.get("default_branch", "main"),
                owner_id=entry.get("owner_id"),
                application_id=entry.get("application_id"),
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: repositories[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        repos.append(repo)
    return repos


def parse_services(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> list[Service]:
    data = load_yaml(path)
    entries = data.get("services") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'services' must be a list")
    provenance = make_provenance(
        "catalog.services.yaml", "catalog_parser", source_path, ingested_at
    )
    services: list[Service] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: services[{idx}] must be a mapping")
        try:
            exposure = _as_enum(entry.get("exposure", "internal"), ExposureType, "exposure", path)
            env = _as_enum(entry.get("environment", "production"), Environment, "environment", path)
            service = Service(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                application_id=entry["application_id"],
                exposure=exposure,
                environment=env,
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: services[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        services.append(service)
    # silence unused helper warning: parse_optional_datetime is exported for symmetry.
    _ = parse_optional_datetime
    return services
