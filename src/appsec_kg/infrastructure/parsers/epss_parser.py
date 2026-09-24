"""Parser for the FIRST.org EPSS v4 daily snapshot.

Accepts the official CSV format::

    #model_version:v2024.03.14,score_date:2025-05-19T00:00:00+0000
    cve,epss,percentile
    CVE-2021-44228,0.97543,0.99876

and the JSON variant::

    {"score_date": "...", "data": [{"cve": "CVE-2021-44228", "epss": 0.975, "percentile": 0.998}, ...]}

The parser is offline-only - it never downloads the feed itself.
"""

from __future__ import annotations

import csv
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers._common import (
    parser_entrypoint,
    read_input_text,
    short_repr,
)

_HEADER_DATE_RE = re.compile(r"score_date:([^,\s]+)")
_CSV_REQUIRED_FIELDS = {"cve", "epss", "percentile"}


@dataclass(frozen=True)
class EpssScore:
    cve_id: str
    epss: float
    percentile: float
    observed_at: datetime


def _parse_iso(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        return datetime.now(UTC)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _coerce_float(value: str, *, field: str, path: Path, row: int) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise ParseError(
            f"{path}: row {row}: field {field!r} is not numeric ({short_repr(value)})"
        ) from exc
    return number


def _load_csv(path: Path) -> dict[str, EpssScore]:
    text = read_input_text(path)
    if not text.strip():
        raise ParseError(f"{path}: empty EPSS snapshot")

    lines = text.splitlines()
    observed_at = datetime.now(UTC)
    # First non-blank line may carry a `#model_version:..,score_date:..` header.
    cursor = 0
    while cursor < len(lines) and not lines[cursor].strip():
        cursor += 1
    if cursor < len(lines) and lines[cursor].lstrip().startswith("#"):
        match = _HEADER_DATE_RE.search(lines[cursor])
        if match:
            observed_at = _parse_iso(match.group(1))
        cursor += 1

    body = "\n".join(lines[cursor:])
    reader = csv.DictReader(body.splitlines())
    try:
        return _read_csv_rows(path, reader, observed_at)
    except csv.Error as exc:
        # csv.Error (a field over the csv module's 131072-character limit) is not a
        # ValueError, so the parser_entrypoint conversion does not see it. The underlying
        # csv reader's line_num counts the failing line too (DictReader's lags one row);
        # it starts at the header, after the lines skipped above.
        raise ParseError(
            f"{path}: line {cursor + reader.reader.line_num}: invalid CSV: {exc}"
        ) from exc


def _read_csv_rows(
    path: Path, reader: csv.DictReader[str], observed_at: datetime
) -> dict[str, EpssScore]:
    if not reader.fieldnames or not _CSV_REQUIRED_FIELDS.issubset(set(reader.fieldnames)):
        raise ParseError(
            f"{path}: EPSS CSV header must include cve,epss,percentile; "
            f"got {short_repr(reader.fieldnames)}"
        )

    scores: dict[str, EpssScore] = {}
    for idx, row in enumerate(reader, start=1):
        cve = (row.get("cve") or "").strip().upper()
        if not cve:
            continue
        epss = _coerce_float(row["epss"], field="epss", path=path, row=idx)
        percentile = _coerce_float(row["percentile"], field="percentile", path=path, row=idx)
        if not 0.0 <= epss <= 1.0 or not 0.0 <= percentile <= 1.0:
            # Out-of-range row: skip silently; corrupt rows shouldn't fail the whole feed.
            continue
        scores[cve] = EpssScore(
            cve_id=cve, epss=epss, percentile=percentile, observed_at=observed_at
        )
    return scores


def _load_json(path: Path) -> dict[str, EpssScore]:
    try:
        payload = json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc

    if isinstance(payload, list):
        records = payload
        observed_at = datetime.now(UTC)
    elif isinstance(payload, dict):
        records = payload.get("data") or []
        observed_at = _parse_iso(payload.get("score_date"))
    else:
        raise ParseError(f"{path}: unsupported EPSS JSON layout")

    scores: dict[str, EpssScore] = {}
    for idx, row in enumerate(records, start=1):
        if not isinstance(row, dict):
            continue
        cve = str(row.get("cve") or "").strip().upper()
        if not cve:
            continue
        try:
            epss = float(row["epss"])
            percentile = float(row["percentile"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ParseError(f"{path}: row {idx}: missing or invalid epss/percentile") from exc
        if not 0.0 <= epss <= 1.0 or not 0.0 <= percentile <= 1.0:
            continue
        scores[cve] = EpssScore(
            cve_id=cve, epss=epss, percentile=percentile, observed_at=observed_at
        )
    return scores


@parser_entrypoint
def load_epss_feed(path: Path) -> dict[str, EpssScore]:
    """Return a ``{CVE-ID: EpssScore}`` map from an EPSS CSV or JSON snapshot."""
    if not path.is_file():
        raise ParseError(f"EPSS feed not found: {path}")
    if path.suffix.lower() == ".json":
        return _load_json(path)
    return _load_csv(path)


__all__ = ["EpssScore", "load_epss_feed"]
