"""Shared helpers for parsers."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from appsec_kg.domain.entities import Provenance
from appsec_kg.errors import ParseError  # re-exported for legacy import paths

__all__ = [
    "ParseError",
    "compute_finding_fingerprint",
    "load_yaml",
    "make_provenance",
    "parse_datetime",
    "parse_optional_datetime",
]


_FINGERPRINT_PRIORITY_KEYS = ("primaryLocationLineHash", "contextRegionHash")


def compute_finding_fingerprint(
    *,
    tool: str,
    rule_id: str | None,
    location: str | None,
    sarif_partial_fingerprints: Mapping[str, str] | None = None,
    extra: Mapping[str, str] | None = None,
) -> str:
    """Compute a stable, deterministic fingerprint for a security finding.

    Strategy (ordered):

    1. If ``sarif_partial_fingerprints`` carries a vendor-provided value under
       ``primaryLocationLineHash`` or ``contextRegionHash`` (per SARIF 2.1.0
       section 3.27), reuse it directly — it already captures code-shape
       changes more accurately than coordinates do.
    2. Otherwise, hash a canonical pipe-delimited string built from
       ``tool``, ``rule_id``, ``location`` and any extra deterministic keys.

    Returns a SHA-256 hex digest truncated to 16 characters.
    """

    if sarif_partial_fingerprints:
        for key in _FINGERPRINT_PRIORITY_KEYS:
            value = sarif_partial_fingerprints.get(key)
            if value:
                return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]
        # Fall back to the first key in stable lexical order if no priority match.
        for key in sorted(sarif_partial_fingerprints):
            value = sarif_partial_fingerprints[key]
            if value:
                return hashlib.sha256(f"{key}={value}".encode()).hexdigest()[:16]

    extra_parts = [f"{k}={v}" for k, v in sorted(extra.items())] if extra else []
    canonical = "|".join([tool, rule_id or "", location or "", *extra_parts])
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]


def load_yaml(path: Path) -> dict[str, Any]:
    """Load a YAML document, returning an empty dict if the file is absent."""
    if not path.is_file():
        return {}
    try:
        with path.open("r", encoding="utf-8") as stream:
            data = yaml.safe_load(stream) or {}
    except yaml.YAMLError as exc:
        raise ParseError(f"{path}: invalid YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ParseError(f"{path}: root document must be a mapping, got {type(data).__name__}")
    return data


def parse_datetime(value: Any, field_name: str, path: Path) -> datetime:
    """Parse ISO-8601 timestamps; require timezone-aware values."""
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=UTC)
    if not isinstance(value, str) or not value:
        raise ParseError(f"{path}: field {field_name!r} must be an ISO-8601 string")
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise ParseError(f"{path}: field {field_name!r} is not ISO-8601: {value!r}") from exc
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def parse_optional_datetime(value: Any, field_name: str, path: Path) -> datetime | None:
    if value is None:
        return None
    return parse_datetime(value, field_name, path)


def make_provenance(
    source: str,
    parser: str,
    source_path: str | None,
    ingested_at: datetime,
) -> Provenance:
    return Provenance(
        source=source,
        source_path=source_path,
        ingested_at=ingested_at,
        parser=parser,
    )
