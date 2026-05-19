"""ValidationService: human-readable summary of a workspace ingest.

The :class:`IngestService` already records every parser issue into the
:class:`ParsedBundle`. This service turns that bundle into a textual report
suitable for the CLI ``appsec-kg validate`` command.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.parse_result import ParsedBundle, ValidationIssue
from appsec_kg.application.workspace import WorkspaceLayout


@dataclass(frozen=True)
class FilePresence:
    """Whether a workspace file was found, and how many records it produced."""

    label: str
    path: str
    required: bool
    present: bool

    def line(self, *, max_label: int) -> str:
        marker = "ok " if self.present else ("MISS" if self.required else "skip")
        return f"  [{marker}] {self.label.ljust(max_label)}  {self.path}"


@dataclass
class ValidationReport:
    """Outcome of running validation against a workspace."""

    workspace_root: Path
    files: list[FilePresence]
    counts: dict[str, int]
    issues: list[ValidationIssue]
    bundle: ParsedBundle

    @property
    def errors(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.level == "error"]

    @property
    def warnings(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.level == "warning"]

    @property
    def has_errors(self) -> bool:
        return bool(self.errors)

    def render_text(self) -> str:
        max_label = max((len(f.label) for f in self.files), default=0)
        lines: list[str] = [f"Workspace: {self.workspace_root}", ""]
        lines.append("Files")
        for fp in self.files:
            lines.append(fp.line(max_label=max_label))

        lines.append("")
        lines.append("Counts")
        for kind, count in self.counts.items():
            lines.append(f"  {kind.ljust(15)} {count}")

        lines.append("")
        lines.append("Issues")
        if not self.issues:
            lines.append("  (none)")
        else:
            for issue in self.issues:
                lines.append(f"  {issue.format_line()}")

        lines.append("")
        verdict = "FAIL" if self.has_errors else "OK"
        lines.append(f"Result: {verdict}  errors={len(self.errors)}  warnings={len(self.warnings)}")
        return "\n".join(lines) + "\n"


class ValidationService:
    """Inspects a workspace and produces a :class:`ValidationReport`."""

    def __init__(self, ingest_service: IngestService | None = None) -> None:
        self._ingest = ingest_service or IngestService()

    def run(self, workspace_root: str | Path) -> ValidationReport:
        layout = WorkspaceLayout(root=Path(workspace_root).resolve())
        files = self._inspect_files(layout)
        bundle = self._ingest.ingest(layout.root)
        return ValidationReport(
            workspace_root=layout.root,
            files=files,
            counts=bundle.counts(),
            issues=list(bundle.issues),
            bundle=bundle,
        )

    @staticmethod
    def _inspect_files(layout: WorkspaceLayout) -> list[FilePresence]:
        candidates: list[tuple[str, Path, bool]] = [
            ("applications", layout.applications_file, True),
            ("owners", layout.owners_file, False),
            ("repositories", layout.repositories_file, True),
            ("services", layout.services_file, False),
            ("pipelines", layout.pipelines_file, False),
            ("policies", layout.policies_file, False),
            ("controls", layout.controls_file, False),
            ("exceptions", layout.exceptions_file, False),
            ("releases", layout.releases_file, False),
        ]
        files = [
            FilePresence(
                label=label,
                path=layout.relative(path),
                required=required,
                present=path.is_file(),
            )
            for label, path, required in candidates
        ]
        sarif_files = layout.sarif_files()
        files.append(
            FilePresence(
                label="findings/*.sarif",
                path=layout.relative(layout.findings_dir) + "/*.sarif",
                required=False,
                present=bool(sarif_files),
            )
        )
        sbom_files = layout.sbom_files()
        files.append(
            FilePresence(
                label="sbom/*.cyclonedx.json",
                path=layout.relative(layout.sbom_dir) + "/*.cyclonedx.json",
                required=False,
                present=bool(sbom_files),
            )
        )
        return files
