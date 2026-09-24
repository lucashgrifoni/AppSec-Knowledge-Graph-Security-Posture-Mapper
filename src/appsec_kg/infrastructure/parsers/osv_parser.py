"""Parser for OSV (Open Source Vulnerability) JSON files.

Supports both single-record and batch OSV documents per the OSV schema 1.x.
See https://ossf.github.io/osv-schema/ for the format.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from appsec_kg.domain.entities import Vulnerability
from appsec_kg.domain.enums import Severity
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    make_provenance,
    parse_optional_datetime,
    parser_entrypoint,
    read_input_text,
)


@dataclass
class OsvResult:
    """Result of parsing an OSV document.

    ``package_to_vuln_ids`` indexes by ``dep:<purl>`` when a PURL is present,
    falling back to ``dep:<ecosystem>:<package>@<version>`` so the
    IngestService can correlate against dependencies emitted from SBOM
    parsers.
    """

    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    package_to_vuln_ids: dict[str, list[str]] = field(default_factory=dict)


_SEVERITY_FALLBACK = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "none": Severity.INFO,
}


def _severity_from_cvss_score(score: float | None) -> Severity:
    if score is None:
        return Severity.MEDIUM
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.INFO


def _cvss_score_from_vector(vector: str | None) -> float | None:
    """Pull the numeric base score out of a CVSS vector string when present.

    OSV stores severity as ``{"type": "CVSS_V3", "score": "<vector>"}``. The
    vector itself does not embed a base score, but several emitters also place
    the numeric score in ``database_specific.cvss``. We accept both shapes.
    """
    return None  # Strict by default; numeric extraction is handled upstream.


def _resolve_severity(
    entry: dict[str, Any],
) -> tuple[Severity, float | None, str | None, str | None]:
    """Return (severity_enum, cvss_score, cvss_vector, cvss_version) for an OSV record."""
    cvss_score: float | None = None
    cvss_vector: str | None = None
    cvss_version: str | None = None
    db = entry.get("database_specific") or {}
    raw_db_cvss = db.get("cvss") if isinstance(db, dict) else None
    if isinstance(raw_db_cvss, int | float):
        cvss_score = float(raw_db_cvss)
    elif isinstance(raw_db_cvss, dict):
        score_field = raw_db_cvss.get("score")
        if isinstance(score_field, int | float):
            cvss_score = float(score_field)
    for sev in entry.get("severity") or []:
        if not isinstance(sev, dict):
            continue
        sev_type = sev.get("type")
        if sev_type in ("CVSS_V3", "CVSS_V4"):
            value = sev.get("score")
            if isinstance(value, int | float):
                cvss_score = float(value)
            elif isinstance(value, str) and value.upper().startswith("CVSS:"):
                cvss_vector = value
                cvss_version = value.split("/", 1)[0].replace("CVSS:", "").strip() or None
            break
    if cvss_score is not None:
        return _severity_from_cvss_score(cvss_score), cvss_score, cvss_vector, cvss_version
    db_sev = db.get("severity") if isinstance(db, dict) else None
    if isinstance(db_sev, str):
        return (
            _SEVERITY_FALLBACK.get(db_sev.lower(), Severity.MEDIUM),
            None,
            cvss_vector,
            cvss_version,
        )
    return Severity.MEDIUM, None, cvss_vector, cvss_version


def _split_aliases(entry_id: str, aliases: list[str]) -> tuple[str | None, str | None]:
    """Extract canonical CVE and GHSA ids from ``id`` + ``aliases``."""
    candidates = [entry_id, *aliases]
    cve = next((c for c in candidates if isinstance(c, str) and c.startswith("CVE-")), None)
    ghsa = next((c for c in candidates if isinstance(c, str) and c.startswith("GHSA-")), None)
    return cve, ghsa


def _key_for_package(purl: str | None, ecosystem: str, name: str, version: str) -> str:
    if purl:
        return f"dep:{purl}"
    return f"dep:{ecosystem.lower()}:{name}@{version}"


@parser_entrypoint
def parse_osv(path: Path, *, ingested_at: datetime, source_path: str) -> OsvResult:
    """Parse an OSV JSON file (single record or list)."""
    if not path.is_file():
        return OsvResult()
    try:
        document = json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc

    if isinstance(document, dict) and "id" in document:
        records: list[dict[str, Any]] = [document]
    elif isinstance(document, list):
        records = [r for r in document if isinstance(r, dict)]
    elif isinstance(document, dict) and isinstance(document.get("vulns"), list):
        records = [r for r in document["vulns"] if isinstance(r, dict)]
    else:
        raise ParseError(
            f"{path}: unsupported OSV layout - expected a record, a list, or {{'vulns': [...]}}"
        )

    provenance = make_provenance("osv", "osv_parser", source_path, ingested_at)
    result = OsvResult()

    for record in records:
        entry_id = record.get("id")
        if not isinstance(entry_id, str) or not entry_id:
            raise ParseError(f"{path}: record missing 'id'")

        if record.get("withdrawn"):
            # OSV records can be retracted by the upstream database; skip.
            continue

        aliases = [a for a in (record.get("aliases") or []) if isinstance(a, str)]
        cve_id, ghsa_id = _split_aliases(entry_id, aliases)
        severity, cvss_score, cvss_vector, cvss_version = _resolve_severity(record)

        published_at = parse_optional_datetime(record.get("published"), "published", path)
        summary = record.get("summary")
        details = record.get("details")
        vuln_id = f"vuln:{entry_id}"
        vulnerability = Vulnerability(
            id=vuln_id,
            name=summary or entry_id,
            description=details,
            observed_at=ingested_at,
            cve_id=cve_id,
            ghsa_id=ghsa_id,
            severity=severity,
            published_at=published_at,
            summary=summary,
            cvss_base=cvss_score,
            cvss_vector=cvss_vector,
            cvss_version=cvss_version,
            provenance=provenance,
        )
        result.vulnerabilities.append(vulnerability)

        for affected in record.get("affected") or []:
            if not isinstance(affected, dict):
                continue
            package = affected.get("package") or {}
            if not isinstance(package, dict):
                continue
            name = package.get("name")
            ecosystem = package.get("ecosystem") or "unknown"
            purl = package.get("purl")
            if not isinstance(name, str):
                continue
            versions = [v for v in (affected.get("versions") or []) if isinstance(v, str)]
            if not versions:
                versions = [""]  # version-less correlation by name+ecosystem alone
            for version in versions:
                key = _key_for_package(
                    purl if isinstance(purl, str) else None, ecosystem, name, version
                )
                result.package_to_vuln_ids.setdefault(key, []).append(vuln_id)

    return result
