"""Parser for CycloneDX 1.4 / 1.5 SBOM JSON documents."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from appsec_kg.domain.entities import Artifact, Dependency, Sbom, Vulnerability
from appsec_kg.domain.enums import Severity
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    make_provenance,
    parse_optional_datetime,
    parser_entrypoint,
    read_input_text,
    short_repr,
)


@dataclass
class CycloneDXResult:
    artifact: Artifact | None
    dependencies: list[Dependency]
    vulnerabilities: list[Vulnerability]
    dependency_to_vulnerabilities: dict[str, list[str]]
    sbom: Sbom | None = None
    # From `metadata.properties`, so it is known even when `metadata.component` is absent.
    application_id: str | None = None


def _severity_from_string(value: str | None) -> Severity:
    if not value:
        return Severity.MEDIUM
    lowered = value.lower()
    mapping = {
        "critical": Severity.CRITICAL,
        "high": Severity.HIGH,
        "medium": Severity.MEDIUM,
        "moderate": Severity.MEDIUM,
        "low": Severity.LOW,
        "informational": Severity.INFO,
        "info": Severity.INFO,
        "none": Severity.INFO,
    }
    return mapping.get(lowered, Severity.MEDIUM)


def _ecosystem_from_purl(purl: str | None) -> str:
    if not purl or not purl.startswith("pkg:"):
        return "unknown"
    remainder = purl[4:]
    return remainder.split("/", 1)[0] if "/" in remainder else remainder


def _derive_dependency_id(purl: str | None, name: str, version: str) -> str:
    if purl:
        return f"dep:{purl}"
    return f"dep:{name}@{version}"


@parser_entrypoint
def parse_cyclonedx(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> CycloneDXResult:
    if not path.is_file():
        return CycloneDXResult(None, [], [], {})
    try:
        document = json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise ParseError(
            f"{path}: CycloneDX root must be a JSON object, got {type(document).__name__}"
        )

    if (bom_format := document.get("bomFormat")) and bom_format != "CycloneDX":
        raise ParseError(
            f"{path}: unsupported bomFormat {short_repr(bom_format)}, expected 'CycloneDX'"
        )

    provenance = make_provenance("cyclonedx", "cyclonedx_parser", source_path, ingested_at)

    metadata = document.get("metadata") or {}
    component = metadata.get("component") or {}
    application_id = None
    for prop in metadata.get("properties") or []:
        if isinstance(prop, dict) and prop.get("name") == "application_id":
            application_id = prop.get("value")
            break

    artifact: Artifact | None = None
    if component:
        artifact = Artifact(
            id=f"artifact:{component.get('bom-ref') or component.get('name') or 'unknown'}",
            name=component.get("name") or "unnamed-artifact",
            description=component.get("description"),
            observed_at=ingested_at,
            pipeline_id=None,
            application_id=application_id,
            artifact_type=component.get("type") or "application",
            version=component.get("version"),
            digest=None,
            provenance=provenance,
        )

    components: list[dict[str, Any]] = list(document.get("components") or [])
    purl_to_dep_id: dict[str, str] = {}
    bom_ref_to_dep_id: dict[str, str] = {}
    dependencies: list[Dependency] = []

    for idx, comp in enumerate(components):
        if not isinstance(comp, dict):
            raise ParseError(f"{path}: components[{idx}] must be a mapping")
        name = comp.get("name")
        version = comp.get("version")
        if not name or version is None:
            continue
        purl = comp.get("purl")
        dep_id = _derive_dependency_id(purl, name, version)
        ecosystem = _ecosystem_from_purl(purl)
        dependency = Dependency(
            id=dep_id,
            name=name,
            observed_at=ingested_at,
            package_name=name,
            version=str(version),
            ecosystem=ecosystem,
            purl=purl,
            direct=(comp.get("scope") in (None, "required")),
            provenance=provenance,
        )
        dependencies.append(dependency)
        if purl:
            purl_to_dep_id[purl] = dep_id
        if comp.get("bom-ref"):
            bom_ref_to_dep_id[comp["bom-ref"]] = dep_id

    vulnerabilities_raw = document.get("vulnerabilities") or []
    vulnerabilities: list[Vulnerability] = []
    dep_to_vulns: dict[str, list[str]] = {}

    for idx, vuln in enumerate(vulnerabilities_raw):
        if not isinstance(vuln, dict):
            raise ParseError(f"{path}: vulnerabilities[{idx}] must be a mapping")
        vuln_id = vuln.get("id") or vuln.get("bom-ref")
        if not vuln_id:
            continue
        ratings = vuln.get("ratings") or []
        severity_text: str | None = None
        for rating in ratings:
            if isinstance(rating, dict) and rating.get("severity"):
                severity_text = rating["severity"]
                break
        severity = _severity_from_string(severity_text)
        published = parse_optional_datetime(vuln.get("published"), "published", path)
        cwes = [f"CWE-{cwe}" for cwe in (vuln.get("cwes") or []) if cwe is not None]

        vulnerability = Vulnerability(
            id=f"vuln:{vuln_id}",
            name=vuln_id,
            description=vuln.get("description"),
            observed_at=ingested_at,
            cve_id=vuln_id if vuln_id.upper().startswith("CVE-") else None,
            ghsa_id=vuln_id if vuln_id.upper().startswith("GHSA-") else None,
            cwe_ids=cwes,
            severity=severity,
            published_at=published,
            summary=vuln.get("description"),
            provenance=provenance,
        )
        vulnerabilities.append(vulnerability)

        affects = vuln.get("affects") or []
        for affect in affects:
            if not isinstance(affect, dict):
                continue
            ref = affect.get("ref")
            dep_id = None
            if ref and ref in bom_ref_to_dep_id:
                dep_id = bom_ref_to_dep_id[ref]
            elif ref and ref in purl_to_dep_id:
                dep_id = purl_to_dep_id[ref]
            if dep_id:
                dep_to_vulns.setdefault(dep_id, []).append(vulnerability.id)

    # Key the Sbom on the *document*, not on `metadata.component`. Two SBOMs describing
    # the same component - one per release or per environment, the normal way this tool
    # is fed - used to collide on the same id, so one was silently dropped while the
    # graph metadata still counted both. The file name is unique within the workspace
    # and stable across runs, which `document_digest` would not be.
    spec_version = document.get("specVersion")
    sbom = Sbom(
        id=f"sbom:cyclonedx:{path.name}",
        name=f"SBOM {component.get('name') or path.stem} (CycloneDX)",
        observed_at=ingested_at,
        sbom_format="cyclonedx",
        spec_version=str(spec_version) if spec_version is not None else None,
        document_digest="sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
        artifact_id=artifact.id if artifact is not None else None,
        component_count=len(dependencies),
        provenance=provenance,
    )

    return CycloneDXResult(
        artifact=artifact,
        dependencies=dependencies,
        vulnerabilities=vulnerabilities,
        dependency_to_vulnerabilities=dep_to_vulns,
        sbom=sbom,
        application_id=application_id,
    )
