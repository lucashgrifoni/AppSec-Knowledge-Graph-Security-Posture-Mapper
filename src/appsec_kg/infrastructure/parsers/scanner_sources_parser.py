"""Parser for ``findings/sources.yaml``: the application/repository each scanner file belongs to.

SARIF results carry ``application_id`` / ``repository_id`` in their ``properties``. Trivy,
Grype, gitleaks and Dependabot JSON have no such field, so the workspace declares the link
once per file::

    sources:
      - file: payments-api.gitleaks.json   # file name inside findings/
        repository_id: repo:payments-api
      - file: payments-api.trivy.json
        application_id: app:payments-api
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    load_yaml,
    parser_entrypoint,
    short_repr,
)


@dataclass(frozen=True)
class ScannerSource:
    application_id: str | None
    repository_id: str | None


@parser_entrypoint
def parse_scanner_sources(path: Path) -> dict[str, ScannerSource]:
    """Return ``{file name: link}``; an absent file declares no links."""
    data = load_yaml(path)
    entries = data.get("sources") or []
    if not isinstance(entries, list):
        raise ParseError(f"{path}: 'sources' must be a list")
    sources: dict[str, ScannerSource] = {}
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise ParseError(f"{path}: sources[{idx}] must be a mapping")
        file_name = entry.get("file")
        if not isinstance(file_name, str) or not file_name:
            raise ParseError(f"{path}: sources[{idx}] missing required field 'file'")
        for field_name in ("application_id", "repository_id"):
            value = entry.get(field_name)
            if value is not None and (not isinstance(value, str) or not value):
                raise ParseError(f"{path}: sources[{idx}].{field_name} must be a non-empty string")
        link = ScannerSource(
            application_id=entry.get("application_id"),
            repository_id=entry.get("repository_id"),
        )
        if link.application_id is None and link.repository_id is None:
            raise ParseError(
                f"{path}: sources[{idx}] ({short_repr(file_name)}) must declare "
                "application_id or repository_id"
            )
        if file_name in sources:
            raise ParseError(f"{path}: sources[{idx}] repeats file {short_repr(file_name)}")
        sources[file_name] = link
    return sources


__all__ = ["ScannerSource", "parse_scanner_sources"]
