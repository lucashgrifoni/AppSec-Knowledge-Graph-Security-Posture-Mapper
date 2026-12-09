"""The SVG `appsec-kg badge` writes.

The renderer had no test (37% line coverage) and interpolated `--label` into the SVG
without XML escaping: a label such as `R&D` produced a file no XML parser accepts, and a
label holding markup ended up as elements of the badge.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.infrastructure.exporters import badge_exporter
from appsec_kg.infrastructure.exporters.badge_exporter import render_posture_badge
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph
from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
SVG = "{http://www.w3.org/2000/svg}"

# The colour each grade must be drawn in: the badge's documented contract.
GRADE_COLOR = {
    "A": "#16a34a",
    "B": "#65a30d",
    "C": "#ca8a04",
    "D": "#ea580c",
    "F": "#b91c1c",
    "-": "#6b7280",
}

runner = CliRunner()


@pytest.fixture(scope="module")
def demo_graph() -> SecurityGraph:
    return GraphService().build(IngestService().ingest(DEMO))


def _parts(svg: str) -> tuple[str, str, str, str, str]:
    """Return (aria-label, title, label text, value text, value fill) of a badge."""
    root = ET.fromstring(svg)
    texts = [t.text or "" for t in root.iter(f"{SVG}text")]
    rects = list(root.iter(f"{SVG}rect"))
    assert len(texts) == 2, svg
    title = root.find(f"{SVG}title")
    assert title is not None
    # Rects: the mask, the label background, the value background, the gloss.
    return root.get("aria-label") or "", title.text or "", texts[0], texts[1], rects[2].get("fill")


def test_badge_shows_the_worst_application_grade(demo_graph: SecurityGraph) -> None:
    worst = min(ScoringService().score_applications(demo_graph), key=lambda s: s.score())
    value = f"{worst.grade()} ({worst.score()})"

    aria, title, label, text, fill = _parts(render_posture_badge(demo_graph))

    assert aria == title == f"posture: {value}"
    assert (label, text) == ("posture", value)
    assert fill == GRADE_COLOR[worst.grade()]


@pytest.mark.parametrize(("grade", "score"), [("A", 95), ("B", 80), ("C", 65), ("D", 50), ("F", 0)])
def test_badge_colour_follows_the_grade(
    grade: str, score: int, demo_graph: SecurityGraph, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(
        badge_exporter, "_compute_overall_grade", lambda _graph, _scoring=None: (grade, score)
    )

    _, _, _, text, fill = _parts(render_posture_badge(demo_graph))

    assert text == f"{grade} ({score})"
    assert fill == GRADE_COLOR[grade]


@pytest.mark.parametrize(
    "label",
    ["R&D", "a < b", 'say "hi"', "<script>alert(1)</script>", 'x"><script>alert(1)</script>'],
)
def test_badge_label_is_escaped(label: str, demo_graph: SecurityGraph) -> None:
    svg = render_posture_badge(demo_graph, label=label)

    aria, title, text, value, _ = _parts(svg)  # raises ParseError when not well-formed

    assert text == label
    assert aria == title == f"{label}: {value}"
    assert not list(ET.fromstring(svg).iter(f"{SVG}script"))


def test_badge_on_a_graph_with_no_application_reads_n_a(tmp_path: Path) -> None:
    """Kept on purpose: the badge shows `n/a` in gray and exits 0, never a grade it did not
    compute. Failing a pipeline on an empty graph is the gate's job (exit 3)."""
    graph = tmp_path / "empty.json"
    graph.write_text('{"schema_version": "1.0", "nodes": [], "edges": []}', encoding="utf-8")
    out = tmp_path / "badge.svg"

    result = runner.invoke(app, ["badge", str(graph), "--out", str(out)])

    assert result.exit_code == 0, result.output
    aria, _, _, text, fill = _parts(out.read_text(encoding="utf-8"))
    assert aria == "posture: n/a"
    assert text == "n/a"
    assert fill == GRADE_COLOR["-"]


def test_badge_cli_writes_a_well_formed_svg_for_any_label(tmp_path: Path) -> None:
    graph = tmp_path / "graph.json"
    assert runner.invoke(app, ["ingest", str(DEMO), "--out", str(graph)]).exit_code == 0
    out = tmp_path / "badge.svg"

    result = runner.invoke(app, ["badge", str(graph), "--label", "R&D <team>", "--out", str(out)])

    assert result.exit_code == 0, result.output
    _, _, label, _, _ = _parts(out.read_text(encoding="utf-8"))
    assert label == "R&D <team>"
