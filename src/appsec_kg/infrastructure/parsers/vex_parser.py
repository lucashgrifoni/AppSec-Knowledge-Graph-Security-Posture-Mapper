"""Parser for VEX (Vulnerability Exploitability eXchange) statements.

Supports two formats:

- **CycloneDX VEX 1.5** standalone documents (``*.vex.json``), where
  ``vulnerabilities[].analysis`` carries the VEX state and justification.
- **OpenVEX 0.x** documents (``*.openvex.json``), where ``statements[]`` is
  the canonical container.

Both formats are detected by sniffing the top-level keys.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from appsec_kg.domain.entities import VexStatement
from appsec_kg.domain.enums import VexJustification, VexState
from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers._common import (
    load_json,
    make_provenance,
    parse_optional_datetime,
    parser_entrypoint,
)

_VALID_STATES = {state.value for state in VexState}
_VALID_JUSTIFICATIONS = {justification.value for justification in VexJustification}
_SAFE_ID_RE = re.compile(r"[^A-Za-z0-9._:-]+")


def _slugify(value: str) -> str:
    return _SAFE_ID_RE.sub("-", value).strip("-")


def _generated_id(prefix: str, source_path: str, vuln_id: str, idx: int) -> str:
    """Id for a statement its document gives none: ``<prefix>:<file>:<vulnerability>:<index>``.

    The file name keeps two documents that list one vulnerability at the same index apart
    (one VEX file per product lists the same CVE first); without it the graph kept one of the
    two statements and dropped the other.
    """
    return f"{prefix}:{_slugify(Path(source_path).name)}:{_slugify(vuln_id)}:{idx}"


def _normalize_state(value: object) -> VexState | None:
    if not isinstance(value, str):
        return None
    normalized = value.replace("-", "_").replace(" ", "_").lower()
    return VexState(normalized) if normalized in _VALID_STATES else None


def _normalize_justification(value: object) -> VexJustification | None:
    if not isinstance(value, str):
        return None
    normalized = value.replace("-", "_").replace(" ", "_").lower()
    return VexJustification(normalized) if normalized in _VALID_JUSTIFICATIONS else None


def _detect_format(payload: object) -> str:
    if not isinstance(payload, dict):
        raise ParseError("VEX root must be a JSON object")
    context = payload.get("@context")
    if isinstance(context, str) and "openvex" in context.lower():
        return "openvex"
    if "statements" in payload and "author" in payload:
        return "openvex"
    if payload.get("bomFormat") == "CycloneDX" and "vulnerabilities" in payload:
        return "cyclonedx_vex"
    raise ParseError("unable to identify VEX format (expected OpenVEX or CycloneDX VEX)")


def _parse_openvex(
    payload: dict[str, Any], *, ingested_at: datetime, source_path: str
) -> list[VexStatement]:
    issuer = payload.get("author") or payload.get("authorRole") or "unknown"
    provenance = make_provenance("openvex", "vex_parser", source_path, ingested_at)
    issued_at = (
        parse_optional_datetime(payload.get("timestamp"), "timestamp", Path(source_path))
        or ingested_at
    )
    statements: list[VexStatement] = []
    for idx, raw in enumerate(payload.get("statements") or []):
        if not isinstance(raw, dict):
            continue
        state = _normalize_state(raw.get("status"))
        if state is None:
            continue
        justification = _normalize_justification(raw.get("justification"))
        stmt_issued = (
            parse_optional_datetime(raw.get("timestamp"), "timestamp", Path(source_path))
            or issued_at
        )
        vuln = raw.get("vulnerability") or {}
        if isinstance(vuln, dict):
            vuln_id = vuln.get("name") or vuln.get("id") or vuln.get("@id")
        else:
            vuln_id = vuln
        if not isinstance(vuln_id, str) or not vuln_id:
            continue
        products = raw.get("products") or []
        target_id = None
        if products and isinstance(products[0], dict):
            target_id = (
                products[0].get("@id")
                or products[0].get("identifiers", {}).get("purl")
                or products[0].get("name")
            )
        elif products and isinstance(products[0], str):
            target_id = products[0]
        action = raw.get("action_statement")
        responses = [action] if isinstance(action, str) and action else []
        statement_id = raw.get("@id") or _generated_id("vex:openvex", source_path, vuln_id, idx)
        statements.append(
            VexStatement(
                id=statement_id,
                name=f"OpenVEX statement for {vuln_id}",
                observed_at=stmt_issued,
                state=state,
                justification=justification,
                issuer=str(issuer),
                issued_at=stmt_issued,
                affected_vulnerability_id=vuln_id,
                affected_target_id=str(target_id) if target_id else None,
                response=responses,
                statement_format="openvex",
                provenance=provenance,
            )
        )
    return statements


def _parse_cyclonedx_vex(
    payload: dict[str, Any], *, ingested_at: datetime, source_path: str
) -> list[VexStatement]:
    provenance = make_provenance("cyclonedx_vex", "vex_parser", source_path, ingested_at)
    metadata = payload.get("metadata") or {}
    tool = (metadata.get("tools") or [{}])[0] if isinstance(metadata.get("tools"), list) else {}
    component = metadata.get("component") or {}
    issuer = (
        (tool.get("vendor") if isinstance(tool, dict) else None)
        or component.get("name")
        or "unknown"
    )
    issued_at = (
        parse_optional_datetime(metadata.get("timestamp"), "metadata.timestamp", Path(source_path))
        or ingested_at
    )
    # The product the document is about, found the way an SBOM names its application: the
    # `application_id` property first, then the component itself.
    application_id = next(
        (
            prop.get("value")
            for prop in metadata.get("properties") or []
            if isinstance(prop, dict) and prop.get("name") == "application_id"
        ),
        None,
    )
    product = application_id or component.get("bom-ref") or component.get("name")

    statements: list[VexStatement] = []
    for idx, raw in enumerate(payload.get("vulnerabilities") or []):
        if not isinstance(raw, dict):
            continue
        analysis = raw.get("analysis") or {}
        if not isinstance(analysis, dict):
            continue
        state = _normalize_state(analysis.get("state"))
        if state is None:
            continue
        justification = _normalize_justification(analysis.get("justification"))
        vuln_id = raw.get("id") or raw.get("bom-ref")
        if not isinstance(vuln_id, str) or not vuln_id:
            continue
        affects = raw.get("affects") or []
        target_id = None
        if affects and isinstance(affects[0], dict):
            target_id = affects[0].get("ref")
        response = analysis.get("response") or []
        if not isinstance(response, list):
            response = [str(response)]
        statement_id = _generated_id("vex:cdx", source_path, vuln_id, idx)
        statements.append(
            VexStatement(
                id=statement_id,
                name=f"CycloneDX VEX statement for {vuln_id}",
                observed_at=issued_at,
                state=state,
                justification=justification,
                issuer=str(issuer),
                issued_at=issued_at,
                affected_vulnerability_id=vuln_id,
                affected_target_id=str(target_id) if target_id else None,
                product_id=str(product) if product else None,
                response=[str(r) for r in response if isinstance(r, str)],
                statement_format="cyclonedx_vex",
                provenance=provenance,
            )
        )
    return statements


@parser_entrypoint
def parse_vex(path: Path, *, ingested_at: datetime, source_path: str) -> list[VexStatement]:
    """Read a VEX file (CycloneDX VEX or OpenVEX) and return its statements."""
    if not path.is_file():
        return []
    try:
        payload = load_json(path)
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc

    fmt = _detect_format(payload)
    if fmt == "openvex":
        return _parse_openvex(payload, ingested_at=ingested_at, source_path=source_path)
    return _parse_cyclonedx_vex(payload, ingested_at=ingested_at, source_path=source_path)


__all__ = ["parse_vex"]
