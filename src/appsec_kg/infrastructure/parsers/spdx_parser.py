"""Parser for SPDX 2.3 and 3.0 JSON SBOM documents.

Many Java/Go/Rust toolchains emit SPDX rather than CycloneDX. This parser
reads the JSON SPDX format and maps packages to :class:`Dependency` plus an
:class:`Artifact` for the document's root product. Vulnerabilities are
not part of the SPDX core spec; they come from OSV/CycloneDX VEX/etc.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from appsec_kg.domain.entities import Artifact, Dependency, Sbom
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    make_provenance,
    parser_entrypoint,
    read_input_text,
)


@dataclass
class SpdxResult:
    artifact: Artifact | None = None
    dependencies: list[Dependency] = field(default_factory=list)
    sbom: Sbom | None = None


def _ecosystem_from_purl(purl: str | None) -> str:
    if not purl or not purl.startswith("pkg:"):
        return "unknown"
    remainder = purl[4:]
    return remainder.split("/", 1)[0] if "/" in remainder else remainder


def _purl_from_external_refs(package: dict[str, Any]) -> str | None:
    for ref in package.get("externalRefs") or []:
        if not isinstance(ref, dict):
            continue
        if ref.get("referenceType") == "purl":
            locator = ref.get("referenceLocator")
            if isinstance(locator, str):
                return locator
    return None


def _detect_spdx_version(payload: dict[str, Any]) -> str:
    version = payload.get("spdxVersion")
    if isinstance(version, str):
        return version
    if "@context" in payload and "spdx.dev" in str(payload.get("@context", "")):
        return "SPDX-3.0"
    return "SPDX-2.3"


@parser_entrypoint
def parse_spdx(
    path: Path,
    *,
    ingested_at: datetime,
    source_path: str,
) -> SpdxResult:
    """Parse an SPDX JSON SBOM file."""
    if not path.is_file():
        return SpdxResult()
    try:
        payload = json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ParseError(f"{path}: SPDX root must be a JSON object")

    version = _detect_spdx_version(payload)
    provenance = make_provenance("spdx", "spdx_parser", source_path, ingested_at)

    name = payload.get("name") or path.stem
    doc_id = payload.get("documentNamespace") or payload.get("@id") or f"spdx:{path.stem}"

    application_id = None
    # SPDX 2.3 carries application identification in `creationInfo` or via
    # the document name; some emitters add a custom property mirror.
    creation_info = payload.get("creationInfo") or {}
    if isinstance(creation_info, dict):
        for prop in creation_info.get("annotations") or []:
            if isinstance(prop, dict) and prop.get("name") == "application_id":
                application_id = prop.get("value")
                break

    artifact = Artifact(
        id=f"artifact:{doc_id}",
        name=str(name),
        observed_at=ingested_at,
        artifact_type="sbom",
        application_id=application_id,
        version=str(version),
        provenance=provenance,
    )

    dependencies: list[Dependency] = []
    seen_dep_ids: set[str] = set()
    packages = payload.get("packages") or []
    if not isinstance(packages, list):
        raise ParseError(f"{path}: 'packages' must be a list")

    document_describes = set(payload.get("documentDescribes") or [])
    for package in packages:
        if not isinstance(package, dict):
            continue
        pkg_name = package.get("name")
        pkg_version = package.get("versionInfo") or package.get("version")
        if not isinstance(pkg_name, str) or not isinstance(pkg_version, str):
            continue
        # Skip the root package: either it is named in `documentDescribes`,
        # or its name matches the document name (common SPDX 2.x convention).
        pkg_spdx_id = package.get("SPDXID")
        if (pkg_spdx_id and pkg_spdx_id in document_describes) or pkg_name == name:
            continue
        purl = _purl_from_external_refs(package)
        ecosystem = _ecosystem_from_purl(purl)
        dep_id = f"dep:{purl}" if purl else f"dep:{ecosystem}:{pkg_name}@{pkg_version}"
        if dep_id in seen_dep_ids:
            continue
        seen_dep_ids.add(dep_id)
        dependencies.append(
            Dependency(
                id=dep_id,
                name=f"{pkg_name}@{pkg_version}",
                observed_at=ingested_at,
                package_name=pkg_name,
                version=pkg_version,
                ecosystem=ecosystem,
                purl=purl,
                direct=False,  # SPDX does not consistently carry depth info.
                provenance=provenance,
            )
        )

    # Keyed on the file, like the CycloneDX side: `documentNamespace` is not guaranteed
    # unique across the documents a workspace collects, and the `f"spdx:{path.stem}"`
    # fallback produced a doubled segment (`sbom:spdx:spdx:<stem>`).
    sbom = Sbom(
        id=f"sbom:spdx:{path.name}",
        name=f"SBOM {name} (SPDX)",
        observed_at=ingested_at,
        sbom_format="spdx",
        spec_version=str(version),
        document_digest="sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
        artifact_id=artifact.id if artifact is not None else None,
        component_count=len(dependencies),
        provenance=provenance,
    )

    return SpdxResult(artifact=artifact, dependencies=dependencies, sbom=sbom)


__all__ = ["SpdxResult", "parse_spdx"]
