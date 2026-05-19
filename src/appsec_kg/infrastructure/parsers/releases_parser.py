"""Parser for releases.yaml (releases, evidence, threat models)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from appsec_kg.domain.entities import Evidence, Release, ThreatModel
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    load_yaml,
    make_provenance,
    parse_datetime,
    parse_optional_datetime,
)


@dataclass
class ReleasesResult:
    releases: list[Release]
    evidence: list[Evidence]
    threat_models: list[ThreatModel]


def parse_releases(path: Path, *, ingested_at: datetime, source_path: str) -> ReleasesResult:
    data = load_yaml(path)
    releases_raw = data.get("releases") or []
    tms_raw = data.get("threat_models") or []
    if not isinstance(releases_raw, list):
        raise ParseError(f"{path}: 'releases' must be a list")
    if not isinstance(tms_raw, list):
        raise ParseError(f"{path}: 'threat_models' must be a list")

    provenance = make_provenance("releases.yaml", "releases_parser", source_path, ingested_at)

    releases: list[Release] = []
    evidence_list: list[Evidence] = []

    for idx, entry in enumerate(releases_raw):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: releases[{idx}] must be a mapping")
        evidence_entries = entry.get("evidence") or []
        evidence_ids: list[str] = []
        for ev_idx, ev in enumerate(evidence_entries):
            if not isinstance(ev, dict):
                raise ParseError(f"{path}: releases[{idx}].evidence[{ev_idx}] must be a mapping")
            try:
                evidence = Evidence(
                    id=ev["id"],
                    name=ev["name"],
                    description=ev.get("description"),
                    observed_at=parse_datetime(ev.get("observed_at"), "observed_at", path),
                    labels=dict(ev.get("labels") or {}),
                    evidence_type=ev["evidence_type"],
                    reference=ev.get("reference"),
                    collected_at=parse_optional_datetime(
                        ev.get("collected_at"), "collected_at", path
                    ),
                    provenance=provenance,
                )
            except KeyError as exc:
                raise ParseError(
                    f"{path}: releases[{idx}].evidence[{ev_idx}] missing required field {exc.args[0]!r}"
                ) from exc
            evidence_list.append(evidence)
            evidence_ids.append(evidence.id)

        try:
            release = Release(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                application_id=entry["application_id"],
                version=entry["version"],
                released_at=parse_optional_datetime(entry.get("released_at"), "released_at", path),
                change_ticket=entry.get("change_ticket"),
                evidence_ids=evidence_ids,
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: releases[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        releases.append(release)

    threat_models: list[ThreatModel] = []
    for idx, entry in enumerate(tms_raw):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: threat_models[{idx}] must be a mapping")
        try:
            threat_model = ThreatModel(
                id=entry["id"],
                name=entry["name"],
                description=entry.get("description"),
                observed_at=parse_datetime(entry.get("observed_at"), "observed_at", path),
                labels=dict(entry.get("labels") or {}),
                application_id=entry["application_id"],
                methodology=entry.get("methodology", "STRIDE"),
                last_reviewed_at=parse_optional_datetime(
                    entry.get("last_reviewed_at"), "last_reviewed_at", path
                ),
                provenance=provenance,
            )
        except KeyError as exc:
            raise ParseError(
                f"{path}: threat_models[{idx}] missing required field {exc.args[0]!r}"
            ) from exc
        threat_models.append(threat_model)

    return ReleasesResult(releases=releases, evidence=evidence_list, threat_models=threat_models)
