"""Loader for an offline OpenCRE local cache.

OpenCRE (https://opencre.org/) is the OWASP Common Requirement Enumeration:
a graph of "Common Requirements" that crosswalks ASVS, NIST 800-53, ISO
27001, MASVS, CWE and others. We never call the live API; the user is
expected to drop a JSON snapshot at ``opencre/local-cache.json`` in the
workspace.

Expected snapshot shape (compatible with what ``GET /api/cre/{id}`` returns
plus a flat array under ``cres``)::

    {
      "version": "2024.05",
      "cres": [
        {
          "id": "764-507",
          "name": "Validate input from untrusted sources",
          "frameworks": {
            "owasp_asvs": ["V5.1.3"],
            "nist_800_53": ["SI-10"],
            "iso_27001": ["A.14.2.5"]
          }
        }
      ]
    }
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers._common import parser_entrypoint, read_input_text


@dataclass(frozen=True)
class OpenCREEntry:
    cre_id: str
    name: str
    frameworks: dict[str, list[str]] = field(default_factory=dict)


@parser_entrypoint
def load_opencre_cache(path: Path) -> dict[str, OpenCREEntry]:
    """Return ``{cre_id: OpenCREEntry}`` from a local OpenCRE snapshot."""
    if not path.is_file():
        raise ParseError(f"OpenCRE cache not found: {path}")
    try:
        payload = json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ParseError(f"{path}: OpenCRE cache root must be a JSON object")

    cres = payload.get("cres") or payload.get("data") or []
    if not isinstance(cres, list):
        raise ParseError(f"{path}: 'cres' must be a list")

    out: dict[str, OpenCREEntry] = {}
    for entry in cres:
        if not isinstance(entry, dict):
            continue
        cre_id = entry.get("id")
        if not isinstance(cre_id, str) or not cre_id:
            continue
        frameworks_raw = entry.get("frameworks") or {}
        frameworks: dict[str, list[str]] = {}
        if isinstance(frameworks_raw, dict):
            for fw_name, ids in frameworks_raw.items():
                if isinstance(fw_name, str) and isinstance(ids, list):
                    frameworks[fw_name] = [str(x) for x in ids if isinstance(x, str)]
        out[cre_id] = OpenCREEntry(
            cre_id=cre_id,
            name=str(entry.get("name") or cre_id),
            frameworks=frameworks,
        )
    return out


__all__ = ["OpenCREEntry", "load_opencre_cache"]
