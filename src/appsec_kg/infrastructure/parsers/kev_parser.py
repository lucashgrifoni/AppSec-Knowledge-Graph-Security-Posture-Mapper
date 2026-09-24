"""Loader for the CISA Known Exploited Vulnerabilities (KEV) catalog.

Reads the JSON layout published at
`https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`.
The catalog is downloaded by the user; this parser is offline-only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import UTC, date, datetime
from pathlib import Path

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers._common import parser_entrypoint, read_input_text


@dataclass(frozen=True)
class KevEntry:
    cve_id: str
    added_at: datetime | None
    short_description: str | None
    ransomware_use: bool | None


def _parse_date(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        try:
            parsed = datetime.combine(date.fromisoformat(value), datetime.min.time())
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


def _ransomware_use(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        if value.lower() == "known":
            return True
        if value.lower() in ("unknown", "no", ""):
            return False
    return None


@parser_entrypoint
def load_kev_feed(path: Path) -> dict[str, KevEntry]:
    """Return ``{CVE-ID-upper: KevEntry}`` from a CISA KEV JSON file."""
    if not path.is_file():
        raise ParseError(f"KEV feed not found: {path}")
    try:
        payload = json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc

    if not isinstance(payload, dict) or "vulnerabilities" not in payload:
        raise ParseError(f"{path}: KEV feed must have a top-level 'vulnerabilities' list")
    raw_entries = payload.get("vulnerabilities") or []
    if not isinstance(raw_entries, list):
        raise ParseError(f"{path}: 'vulnerabilities' must be a list")

    entries: dict[str, KevEntry] = {}
    for raw in raw_entries:
        if not isinstance(raw, dict):
            continue
        cve = raw.get("cveID")
        if not isinstance(cve, str) or not cve:
            continue
        normalized = cve.upper().strip()
        entries[normalized] = KevEntry(
            cve_id=normalized,
            added_at=_parse_date(raw.get("dateAdded")),
            short_description=raw.get("shortDescription"),
            ransomware_use=_ransomware_use(raw.get("knownRansomwareCampaignUse")),
        )
    return entries


__all__ = ["KevEntry", "load_kev_feed"]
