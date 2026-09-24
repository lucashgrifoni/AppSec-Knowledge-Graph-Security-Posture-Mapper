"""Native scanner output parsers: Trivy, Grype, gitleaks, GitHub Dependabot alerts.

Each parser returns a :class:`ScannerResult` carrying the entities it produced
(findings, vulnerabilities, dependencies) and the cross-reference map the
IngestService needs to wire edges. Output formats are the published JSON
contracts of each tool; the parser is offline-only and never invokes the
scanner itself.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from appsec_kg.domain.entities import Finding, Vulnerability
from appsec_kg.domain.enums import FindingStatus, Severity
from appsec_kg.infrastructure.parsers._common import (
    ParseError,
    compute_finding_fingerprint,
    make_provenance,
    parse_optional_datetime,
    parser_entrypoint,
    read_input_text,
)

_SEVERITY_BY_LABEL: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
    "negligible": Severity.LOW,
    "info": Severity.INFO,
    "informational": Severity.INFO,
    "unknown": Severity.MEDIUM,
}


@dataclass
class ScannerResult:
    findings: list[Finding] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    # dep:<purl-or-key> -> [vuln_id...]
    package_to_vuln_ids: dict[str, list[str]] = field(default_factory=dict)


def _severity_from_label(value: object) -> Severity:
    if isinstance(value, str):
        return _SEVERITY_BY_LABEL.get(value.lower(), Severity.MEDIUM)
    return Severity.MEDIUM


def _load_json(path: Path) -> Any:
    try:
        return json.loads(read_input_text(path))
    except json.JSONDecodeError as exc:
        raise ParseError(f"{path}: invalid JSON: {exc}") from exc


def _split_cvss(score_value: object) -> tuple[float | None, str | None, str | None]:
    """Return (numeric, vector, version) when the score is a CVSS vector or number."""
    if isinstance(score_value, int | float):
        return float(score_value), None, None
    if isinstance(score_value, str) and score_value.upper().startswith("CVSS:"):
        version = score_value.split("/", 1)[0].replace("CVSS:", "").strip() or None
        return None, score_value, version
    return None, None, None


# ---------------------------------------------------------------------------
# Trivy
# ---------------------------------------------------------------------------


@parser_entrypoint
def parse_trivy(path: Path, *, ingested_at: datetime, source_path: str) -> ScannerResult:
    """Parse Trivy JSON output (``trivy fs/image --format json``)."""
    if not path.is_file():
        return ScannerResult()
    document = _load_json(path)
    if not isinstance(document, dict):
        raise ParseError(f"{path}: Trivy root must be a JSON object")

    provenance = make_provenance("trivy", "trivy_parser", source_path, ingested_at)
    result = ScannerResult()
    seen_vuln_ids: set[str] = set()

    for run in document.get("Results") or []:
        if not isinstance(run, dict):
            continue
        target = str(run.get("Target") or "")
        for vuln in run.get("Vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            cve = vuln.get("VulnerabilityID")
            if not isinstance(cve, str) or not cve:
                continue
            cvss_block = vuln.get("CVSS") or {}
            cvss_score: float | None = None
            cvss_vector: str | None = None
            cvss_version: str | None = None
            if isinstance(cvss_block, dict):
                for vendor_data in cvss_block.values():
                    if not isinstance(vendor_data, dict):
                        continue
                    nvd_score = vendor_data.get("V3Score") or vendor_data.get("V4Score")
                    nvd_vector = vendor_data.get("V3Vector") or vendor_data.get("V4Vector")
                    if isinstance(nvd_score, int | float):
                        cvss_score = float(nvd_score)
                    if isinstance(nvd_vector, str):
                        cvss_vector = nvd_vector
                        cvss_version = nvd_vector.split("/", 1)[0].replace("CVSS:", "")
                    if cvss_score is not None:
                        break
            severity = _severity_from_label(vuln.get("Severity"))
            vuln_id = f"vuln:{cve.upper()}"
            if vuln_id not in seen_vuln_ids:
                seen_vuln_ids.add(vuln_id)
                result.vulnerabilities.append(
                    Vulnerability(
                        id=vuln_id,
                        name=vuln.get("Title") or cve,
                        description=vuln.get("Description"),
                        observed_at=ingested_at,
                        cve_id=cve.upper() if cve.upper().startswith("CVE-") else None,
                        severity=severity,
                        published_at=parse_optional_datetime(
                            vuln.get("PublishedDate"), "PublishedDate", path
                        ),
                        summary=vuln.get("Title"),
                        cvss_base=cvss_score,
                        cvss_vector=cvss_vector,
                        cvss_version=cvss_version,
                        provenance=provenance,
                    )
                )
            pkg = vuln.get("PkgName") or vuln.get("PkgIdentifier", {}).get("PURL")
            installed = vuln.get("InstalledVersion") or ""
            if isinstance(pkg, str) and pkg.startswith("pkg:"):
                key = f"dep:{pkg}"
            elif isinstance(pkg, str):
                key = f"dep:trivy:{pkg}@{installed}"
            else:
                key = None
            if key:
                result.package_to_vuln_ids.setdefault(key, []).append(vuln_id)

            # Also expose as Finding so the existing finding rules see it under target context.
            fingerprint = compute_finding_fingerprint(
                tool="trivy",
                rule_id=cve.upper(),
                location=target,
                extra={"package": str(pkg or "")},
            )
            result.findings.append(
                Finding(
                    id=f"finding:{fingerprint}",
                    name=f"{cve.upper()} on {target}",
                    description=vuln.get("Description"),
                    observed_at=ingested_at,
                    tool="trivy",
                    rule_id=cve.upper(),
                    severity=severity,
                    finding_status=FindingStatus.OPEN,
                    location=target,
                    fingerprint=fingerprint,
                    first_seen_at=ingested_at,
                    last_seen_at=ingested_at,
                    cvss_base=cvss_score,
                    cvss_vector=cvss_vector,
                    cvss_version=cvss_version,
                    vulnerability_id=vuln_id,
                    provenance=provenance,
                )
            )
    return result


# ---------------------------------------------------------------------------
# Grype
# ---------------------------------------------------------------------------


@parser_entrypoint
def parse_grype(path: Path, *, ingested_at: datetime, source_path: str) -> ScannerResult:
    """Parse Grype JSON output (``grype <target> -o json``)."""
    if not path.is_file():
        return ScannerResult()
    document = _load_json(path)
    if not isinstance(document, dict):
        raise ParseError(f"{path}: Grype root must be a JSON object")

    provenance = make_provenance("grype", "grype_parser", source_path, ingested_at)
    result = ScannerResult()
    seen_vuln_ids: set[str] = set()

    for match in document.get("matches") or []:
        if not isinstance(match, dict):
            continue
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}
        if not isinstance(vuln, dict) or not isinstance(artifact, dict):
            continue
        vuln_id_raw = vuln.get("id")
        if not isinstance(vuln_id_raw, str) or not vuln_id_raw:
            continue
        severity = _severity_from_label(vuln.get("severity"))
        cvss_block = vuln.get("cvss") or []
        cvss_score: float | None = None
        cvss_vector: str | None = None
        cvss_version: str | None = None
        if isinstance(cvss_block, list) and cvss_block:
            entry = cvss_block[0]
            if isinstance(entry, dict):
                metrics = entry.get("metrics") or {}
                if isinstance(metrics, dict):
                    base_score = metrics.get("baseScore")
                    if isinstance(base_score, int | float):
                        cvss_score = float(base_score)
                if isinstance(entry.get("vector"), str):
                    cvss_vector = entry["vector"]
                    cvss_version = entry["vector"].split("/", 1)[0].replace("CVSS:", "")
                version_field = entry.get("version")
                if not cvss_version and isinstance(version_field, str):
                    cvss_version = version_field

        purl = artifact.get("purl")
        name = artifact.get("name")
        version = artifact.get("version")
        location_str = purl or (f"{name}@{version}" if name and version else "")

        canonical_vuln_id = f"vuln:{vuln_id_raw.upper()}"
        if canonical_vuln_id not in seen_vuln_ids:
            seen_vuln_ids.add(canonical_vuln_id)
            result.vulnerabilities.append(
                Vulnerability(
                    id=canonical_vuln_id,
                    name=vuln.get("description") or vuln_id_raw,
                    description=vuln.get("description"),
                    observed_at=ingested_at,
                    cve_id=vuln_id_raw.upper() if vuln_id_raw.upper().startswith("CVE-") else None,
                    severity=severity,
                    summary=vuln.get("description"),
                    cvss_base=cvss_score,
                    cvss_vector=cvss_vector,
                    cvss_version=cvss_version,
                    provenance=provenance,
                )
            )
        if isinstance(purl, str):
            key = f"dep:{purl}"
        elif isinstance(name, str) and isinstance(version, str):
            key = f"dep:grype:{name}@{version}"
        else:
            key = None
        if key:
            result.package_to_vuln_ids.setdefault(key, []).append(canonical_vuln_id)

        fingerprint = compute_finding_fingerprint(
            tool="grype",
            rule_id=vuln_id_raw.upper(),
            location=str(location_str),
        )
        result.findings.append(
            Finding(
                id=f"finding:{fingerprint}",
                name=f"{vuln_id_raw.upper()} on {location_str or 'unknown'}",
                description=vuln.get("description"),
                observed_at=ingested_at,
                tool="grype",
                rule_id=vuln_id_raw.upper(),
                severity=severity,
                finding_status=FindingStatus.OPEN,
                location=str(location_str) if location_str else None,
                fingerprint=fingerprint,
                first_seen_at=ingested_at,
                last_seen_at=ingested_at,
                cvss_base=cvss_score,
                cvss_vector=cvss_vector,
                cvss_version=cvss_version,
                vulnerability_id=canonical_vuln_id,
                provenance=provenance,
            )
        )
    return result


# ---------------------------------------------------------------------------
# gitleaks
# ---------------------------------------------------------------------------


@parser_entrypoint
def parse_gitleaks(path: Path, *, ingested_at: datetime, source_path: str) -> ScannerResult:
    """Parse gitleaks JSON output (``gitleaks detect --report-format json``)."""
    if not path.is_file():
        return ScannerResult()
    document = _load_json(path)
    if not isinstance(document, list):
        raise ParseError(f"{path}: gitleaks output must be a JSON array of leaks")

    provenance = make_provenance("gitleaks", "gitleaks_parser", source_path, ingested_at)
    result = ScannerResult()

    for leak in document:
        if not isinstance(leak, dict):
            continue
        rule_id = leak.get("RuleID") or leak.get("Rule") or "gitleaks"
        file_path = leak.get("File") or leak.get("file") or ""
        start_line = leak.get("StartLine") or leak.get("startLine") or 0
        location = f"{file_path}:{start_line}" if file_path else None
        description = leak.get("Description") or leak.get("description") or "Secret detected"
        fingerprint = compute_finding_fingerprint(
            tool="gitleaks",
            rule_id=str(rule_id),
            location=location,
            extra={"commit": str(leak.get("Commit") or "")},
        )
        result.findings.append(
            Finding(
                id=f"finding:{fingerprint}",
                name=f"gitleaks {rule_id} on {file_path or 'workspace'}",
                description=description,
                observed_at=ingested_at,
                tool="gitleaks",
                rule_id=str(rule_id),
                severity=Severity.HIGH,
                finding_status=FindingStatus.OPEN,
                location=location,
                fingerprint=fingerprint,
                first_seen_at=ingested_at,
                last_seen_at=ingested_at,
                provenance=provenance,
            )
        )
    return result


# ---------------------------------------------------------------------------
# GitHub Dependabot alerts JSON
# ---------------------------------------------------------------------------


@parser_entrypoint
def parse_dependabot_alerts(
    path: Path, *, ingested_at: datetime, source_path: str
) -> ScannerResult:
    """Parse the JSON returned by ``gh api repos/.../dependabot/alerts``."""
    if not path.is_file():
        return ScannerResult()
    document = _load_json(path)
    if not isinstance(document, list):
        raise ParseError(f"{path}: Dependabot alerts must be a JSON array")

    provenance = make_provenance("dependabot", "dependabot_parser", source_path, ingested_at)
    result = ScannerResult()
    seen_vuln_ids: set[str] = set()

    for alert in document:
        if not isinstance(alert, dict):
            continue
        adv = alert.get("security_advisory") or {}
        identifiers = adv.get("identifiers") or []
        cve_id = None
        ghsa_id = None
        for ident in identifiers:
            if not isinstance(ident, dict):
                continue
            value = ident.get("value")
            if not isinstance(value, str):
                continue
            if ident.get("type") == "CVE" or value.startswith("CVE-"):
                cve_id = value
            elif ident.get("type") == "GHSA" or value.startswith("GHSA-"):
                ghsa_id = value
        external_id = cve_id or ghsa_id or f"DEPENDABOT-{alert.get('number') or 'unknown'}"
        severity = _severity_from_label(adv.get("severity") or alert.get("severity"))
        cvss_data = adv.get("cvss") or {}
        cvss_score: float | None = None
        cvss_vector: str | None = None
        cvss_version: str | None = None
        if isinstance(cvss_data, dict):
            score = cvss_data.get("score")
            if isinstance(score, int | float):
                cvss_score = float(score)
            vector = cvss_data.get("vector_string")
            if isinstance(vector, str):
                cvss_vector = vector
                cvss_version = vector.split("/", 1)[0].replace("CVSS:", "")

        vuln_id = f"vuln:{external_id.upper()}"
        if vuln_id not in seen_vuln_ids:
            seen_vuln_ids.add(vuln_id)
            result.vulnerabilities.append(
                Vulnerability(
                    id=vuln_id,
                    name=adv.get("summary") or external_id,
                    description=adv.get("description"),
                    observed_at=ingested_at,
                    cve_id=cve_id,
                    ghsa_id=ghsa_id,
                    severity=severity,
                    published_at=parse_optional_datetime(
                        adv.get("published_at"), "published_at", path
                    ),
                    summary=adv.get("summary"),
                    cvss_base=cvss_score,
                    cvss_vector=cvss_vector,
                    cvss_version=cvss_version,
                    provenance=provenance,
                )
            )

        dep_package = (
            alert.get("dependency", {}).get("package", {})
            if isinstance(alert.get("dependency"), dict)
            else {}
        )
        ecosystem = dep_package.get("ecosystem") or "unknown"
        pkg_name = dep_package.get("name")
        manifest = (alert.get("dependency") or {}).get("manifest_path", "")
        if isinstance(pkg_name, str):
            key = f"dep:{ecosystem.lower()}:{pkg_name}"
            result.package_to_vuln_ids.setdefault(key, []).append(vuln_id)

        # Finding for visibility in the per-app view.
        fingerprint = compute_finding_fingerprint(
            tool="dependabot",
            rule_id=external_id,
            location=manifest or pkg_name,
        )
        result.findings.append(
            Finding(
                id=f"finding:{fingerprint}",
                name=f"Dependabot alert {external_id}",
                description=adv.get("summary"),
                observed_at=ingested_at,
                tool="dependabot",
                rule_id=external_id,
                severity=severity,
                finding_status=FindingStatus.OPEN,
                location=manifest or pkg_name,
                fingerprint=fingerprint,
                first_seen_at=ingested_at,
                last_seen_at=ingested_at,
                cvss_base=cvss_score,
                cvss_vector=cvss_vector,
                cvss_version=cvss_version,
                vulnerability_id=vuln_id,
                provenance=provenance,
            )
        )
    return result


__all__ = [
    "ScannerResult",
    "parse_dependabot_alerts",
    "parse_gitleaks",
    "parse_grype",
    "parse_trivy",
]

# Touch the helper so static analysis keeps the import even when only one
# subset of parsers is used at a given time.
_ = _split_cvss
