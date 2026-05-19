"""Snapshot tests for the Markdown report and CSV bundle.

When the output legitimately changes, regenerate the fixtures with::

    python -c "from pathlib import Path; \\
      from appsec_kg.application.ingest_service import IngestService; \\
      from appsec_kg.application.graph_service import GraphService; \\
      from appsec_kg.application.report_service import ReportService; \\
      from appsec_kg.infrastructure.exporters.csv_exporter import export_csv_bundle; \\
      b = IngestService().ingest(Path('examples/demo-workspace')); \\
      g = GraphService().build(b); \\
      Path('tests/fixtures/golden/report.md').write_text(ReportService().render_markdown(g), encoding='utf-8'); \\
      export_csv_bundle(g, Path('tests/fixtures/golden/csv'))"

The point of these tests is to catch *silent* regressions in stakeholder-
facing output. When the diff is intentional, regenerating is fine.
"""

from __future__ import annotations

import re
from pathlib import Path

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.report_service import ReportService
from appsec_kg.infrastructure.exporters.csv_exporter import export_csv_bundle

_TIMESTAMP_LINE = re.compile(r"^_Generated [^_]+_$", re.MULTILINE)


def _strip_volatile(text: str) -> str:
    return _TIMESTAMP_LINE.sub("_Generated <ts>_", text)


ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
GOLDEN = ROOT / "tests" / "fixtures" / "golden"


def _graph():
    bundle = IngestService().ingest(DEMO)
    return GraphService().build(bundle)


def test_markdown_report_matches_golden() -> None:
    graph = _graph()
    actual = _strip_volatile(ReportService().render_markdown(graph))
    expected = _strip_volatile((GOLDEN / "report.md").read_text(encoding="utf-8"))
    assert actual == expected, (
        "Markdown report drifted from the golden snapshot. "
        "If the change is intentional, regenerate tests/fixtures/golden/report.md."
    )


def test_csv_bundle_matches_golden(tmp_path: Path) -> None:
    graph = _graph()
    export_csv_bundle(graph, tmp_path)
    actual_files = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*.csv"))
    expected_files = sorted(
        p.relative_to(GOLDEN / "csv").as_posix() for p in (GOLDEN / "csv").rglob("*.csv")
    )
    assert actual_files == expected_files, "CSV bundle file set drifted from golden."

    for rel in actual_files:
        actual_text = (tmp_path / rel).read_text(encoding="utf-8")
        expected_text = (GOLDEN / "csv" / rel).read_text(encoding="utf-8")
        assert actual_text == expected_text, (
            f"CSV {rel!r} drifted from golden. Regenerate the fixture if intentional."
        )
