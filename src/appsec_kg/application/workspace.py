"""Workspace layout helpers.

The CLI operates on a directory whose layout is documented in
``examples/demo-workspace/README.md``. This module encapsulates that layout so
parsers never hard-code paths.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class WorkspaceLayout:
    """Paths derived from a workspace root.

    None of these paths are required to exist - parsers decide how to behave
    when an optional file is missing.
    """

    root: Path

    @property
    def catalog_dir(self) -> Path:
        return self.root / "catalog"

    @property
    def applications_file(self) -> Path:
        return self.catalog_dir / "applications.yaml"

    @property
    def owners_file(self) -> Path:
        return self.catalog_dir / "owners.yaml"

    @property
    def repositories_file(self) -> Path:
        return self.catalog_dir / "repositories.yaml"

    @property
    def services_file(self) -> Path:
        return self.catalog_dir / "services.yaml"

    @property
    def pipelines_file(self) -> Path:
        return self.root / "pipelines" / "pipelines.yaml"

    @property
    def findings_dir(self) -> Path:
        return self.root / "findings"

    @property
    def sbom_dir(self) -> Path:
        return self.root / "sbom"

    @property
    def controls_dir(self) -> Path:
        return self.root / "controls"

    @property
    def policies_file(self) -> Path:
        return self.controls_dir / "policies.yaml"

    @property
    def controls_file(self) -> Path:
        return self.controls_dir / "controls.yaml"

    @property
    def exceptions_file(self) -> Path:
        return self.controls_dir / "exceptions.yaml"

    @property
    def releases_file(self) -> Path:
        return self.root / "releases" / "releases.yaml"

    def sarif_files(self) -> list[Path]:
        if not self.findings_dir.is_dir():
            return []
        return sorted(p for p in self.findings_dir.glob("*.sarif") if p.is_file())

    def sbom_files(self) -> list[Path]:
        if not self.sbom_dir.is_dir():
            return []
        return sorted(p for p in self.sbom_dir.glob("*.cyclonedx.json") if p.is_file())

    def spdx_files(self) -> list[Path]:
        if not self.sbom_dir.is_dir():
            return []
        candidates = list(self.sbom_dir.glob("*.spdx.json")) + list(
            self.sbom_dir.glob("*.spdx-3.json")
        )
        return sorted(p for p in candidates if p.is_file())

    @property
    def osv_dir(self) -> Path:
        return self.findings_dir / "osv"

    def osv_files(self) -> list[Path]:
        if not self.osv_dir.is_dir():
            return []
        return sorted(p for p in self.osv_dir.glob("*.json") if p.is_file())

    @property
    def vex_dir(self) -> Path:
        return self.root / "vex"

    def vex_files(self) -> list[Path]:
        if not self.vex_dir.is_dir():
            return []
        files = list(self.vex_dir.glob("*.vex.json")) + list(self.vex_dir.glob("*.openvex.json"))
        return sorted(p for p in files if p.is_file())

    def trivy_files(self) -> list[Path]:
        if not self.findings_dir.is_dir():
            return []
        return sorted(p for p in self.findings_dir.glob("*.trivy.json") if p.is_file())

    def grype_files(self) -> list[Path]:
        if not self.findings_dir.is_dir():
            return []
        return sorted(p for p in self.findings_dir.glob("*.grype.json") if p.is_file())

    def gitleaks_files(self) -> list[Path]:
        if not self.findings_dir.is_dir():
            return []
        return sorted(p for p in self.findings_dir.glob("*.gitleaks.json") if p.is_file())

    def dependabot_files(self) -> list[Path]:
        if not self.findings_dir.is_dir():
            return []
        return sorted(p for p in self.findings_dir.glob("*.dependabot.json") if p.is_file())

    @property
    def scanner_sources_file(self) -> Path:
        """Links Trivy/Grype/gitleaks/Dependabot files to an application or repository."""
        return self.findings_dir / "sources.yaml"

    def fixed_files(self) -> list[Path]:
        """The fixed-name files the loader reads when they exist (all optional)."""
        return [
            self.applications_file,
            self.owners_file,
            self.repositories_file,
            self.services_file,
            self.pipelines_file,
            self.policies_file,
            self.controls_file,
            self.exceptions_file,
            self.releases_file,
        ]

    def discovered_files(self) -> list[Path]:
        """Every other file the loader reads, as found on disk, in load order.

        The files matched by name pattern, plus ``findings/sources.yaml`` when present.
        Together with :meth:`fixed_files` this is every workspace file ingest reads.
        """
        files = [
            *self.sarif_files(),
            *self.sbom_files(),
            *self.spdx_files(),
            *self.osv_files(),
            *self.trivy_files(),
            *self.grype_files(),
            *self.gitleaks_files(),
            *self.dependabot_files(),
        ]
        if self.scanner_sources_file.is_file():
            files.append(self.scanner_sources_file)
        files.extend(self.vex_files())
        return files

    def relative(self, path: Path) -> str:
        """Return ``path`` as a POSIX-style string relative to the workspace root."""
        try:
            return path.relative_to(self.root).as_posix()
        except ValueError:
            return path.as_posix()
