"""Parser for SARIF 2.1.0 code scanning reports."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from appsec_kg.domain.entities import Finding
from appsec_kg.domain.enums import FindingStatus, Severity
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    compute_finding_fingerprint,
    make_provenance,
    parser_entrypoint,
    read_input_text,
)

# Mapping of SARIF `level` to severity when `security-severity` (CVSS) is absent.
_LEVEL_FALLBACK = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def _severity_from_cvss(score: float | None, level: str | None) -> Severity:
    if score is not None:
        if score >= 9.0:
            return Severity.CRITICAL
        if score >= 7.0:
            return Severity.HIGH
        if score >= 4.0:
            return Severity.MEDIUM
        if score > 0.0:
            return Severity.LOW
        return Severity.INFO
    return _LEVEL_FALLBACK.get((level or "").lower(), Severity.MEDIUM)


def _optional_object(value: Any, path: Path, where: str) -> dict[str, Any]:
    """A SARIF object that may be absent (``{}``); present with another type is malformed."""
    if not value:
        return {}
    if not isinstance(value, dict):
        raise ParseError(f"{path}: {where} must be a mapping, got {type(value).__name__}")
    return value


def _resolve_status(result: dict[str, Any]) -> FindingStatus:
    status_hint = (result.get("properties") or {}).get("status")
    kind = result.get("kind")
    if status_hint:
        try:
            return FindingStatus(status_hint)
        except ValueError:
            pass
    if kind in ("pass", "informational", "notApplicable"):
        return FindingStatus.RESOLVED
    return FindingStatus.OPEN


@parser_entrypoint
def parse_sarif(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> list[Finding]:
    if not path.is_file():
        return []
    try:
        document = json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ParseError(f"{path}: SARIF root must be a JSON object, got {type(document).__name__}")

    runs = document.get("runs") or []
    if not isinstance(runs, list):
        raise ParseError(f"{path}: 'runs' must be a list")

    provenance = make_provenance("sarif", "sarif_parser", source_path, ingested_at)
    findings: list[Finding] = []

    for run_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            raise ParseError(f"{path}: runs[{run_idx}] must be a mapping")
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = driver.get("name") or "unknown"
        rules_index = {
            rule.get("id"): rule for rule in (driver.get("rules") or []) if rule.get("id")
        }
        results = run.get("results") or []
        if not isinstance(results, list):
            raise ParseError(f"{path}: runs[{run_idx}].results must be a list")

        for res_idx, result in enumerate(results):
            if not isinstance(result, dict):
                raise ParseError(f"{path}: runs[{run_idx}].results[{res_idx}] must be a mapping")
            rule_id = result.get("ruleId")
            rule = rules_index.get(rule_id) if rule_id else None
            properties = result.get("properties") or {}
            rule_properties = (rule or {}).get("properties") or {}

            cvss_raw = properties.get("security-severity") or rule_properties.get(
                "security-severity"
            )
            try:
                cvss = float(cvss_raw) if cvss_raw is not None else None
            except (TypeError, ValueError):
                cvss = None

            severity = _severity_from_cvss(cvss, result.get("level"))
            status = _resolve_status(result)

            locations = result.get("locations") or []
            location_str = None
            if locations and isinstance(locations[0], dict):
                where = f"runs[{run_idx}].results[{res_idx}].locations[0].physicalLocation"
                physical = _optional_object(locations[0].get("physicalLocation"), path, where)
                artifact = _optional_object(
                    physical.get("artifactLocation"), path, f"{where}.artifactLocation"
                )
                region = _optional_object(physical.get("region"), path, f"{where}.region")
                uri = artifact.get("uri")
                line = region.get("startLine")
                if uri and line:
                    location_str = f"{uri}:{line}"
                elif uri:
                    location_str = uri

            message_obj = result.get("message") or {}
            name = (
                (rule or {}).get("shortDescription", {}).get("text")
                or message_obj.get("text")
                or rule_id
                or "SARIF finding"
            )

            fingerprint = compute_finding_fingerprint(
                tool=tool_name,
                rule_id=rule_id,
                location=location_str,
                sarif_partial_fingerprints=result.get("partialFingerprints"),
            )
            finding_id = f"finding:{fingerprint}"
            cvss_vector = properties.get("cvss_vector") or rule_properties.get("cvss_vector")
            cvss_version = None
            if isinstance(cvss_vector, str) and cvss_vector.upper().startswith("CVSS:"):
                cvss_version = cvss_vector.split("/", 1)[0].replace("CVSS:", "").strip() or None
            findings.append(
                Finding(
                    id=finding_id,
                    name=name,
                    description=(message_obj.get("text") or None),
                    observed_at=ingested_at,
                    tool=tool_name,
                    rule_id=rule_id,
                    severity=severity,
                    finding_status=status,
                    location=location_str,
                    fingerprint=fingerprint,
                    first_seen_at=ingested_at,
                    last_seen_at=ingested_at,
                    cvss_base=cvss,
                    cvss_vector=cvss_vector if isinstance(cvss_vector, str) else None,
                    cvss_version=cvss_version,
                    application_id=properties.get("application_id"),
                    repository_id=properties.get("repository_id"),
                    pipeline_id=properties.get("pipeline_id"),
                    provenance=provenance,
                )
            )
    return findings
