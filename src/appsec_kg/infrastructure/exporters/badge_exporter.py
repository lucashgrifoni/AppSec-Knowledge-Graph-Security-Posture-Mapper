"""SVG badge exporter for posture grades.

Produces a Shields.io-compatible flat badge. Determines the grade by taking
the worst (lowest) score across all applications in the graph, then renders
a static SVG that can be embedded directly in a README.
"""

from __future__ import annotations

from xml.sax.saxutils import escape

from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

_GRADE_COLOR: dict[str, str] = {
    "A": "#16a34a",  # green
    "B": "#65a30d",  # lime
    "C": "#ca8a04",  # amber
    "D": "#ea580c",  # orange
    "F": "#b91c1c",  # red
    "-": "#6b7280",  # gray
}


def _compute_overall_grade(
    graph: SecurityGraph, scoring: ScoringService | None = None
) -> tuple[str, int]:
    scores = (scoring or ScoringService()).score_applications(graph)
    if not scores:
        return "-", 0
    worst = min(scores, key=lambda s: s.score())
    return worst.grade(), worst.score()


def render_posture_badge(
    graph: SecurityGraph, *, label: str = "posture", scoring: ScoringService | None = None
) -> str:
    """Return the SVG document for an embeddable posture badge.

    The grade reported is the worst grade across all applications; this is
    the conservative choice that matches what a release gate would do.

    With no application to grade (an empty graph, or one ingested without
    ``catalog/applications.yaml``) the badge reads ``n/a`` in gray rather than a
    grade nobody computed. That is a display, not a verdict: failing a pipeline
    on such a graph is the gate's job (exit 3).
    """
    grade, score = _compute_overall_grade(graph, scoring)
    color = _GRADE_COLOR.get(grade, _GRADE_COLOR["-"])
    value_text = f"{grade} ({score})" if grade != "-" else "n/a"

    # Approximate text widths: 7 px per char + 10 px padding on each side.
    label_width = max(60, 6 * len(label) + 16)
    value_width = max(60, 7 * len(value_text) + 16)
    total_width = label_width + value_width

    # `label` is free text from `--label`: `R&D` alone made the file unparseable, and markup
    # in it became elements of the SVG. Label and value are escaped for text and attributes.
    caption = f"{label}: {value_text}"
    aria_label = escape(caption, {'"': "&quot;"})
    caption = escape(caption)
    label = escape(label)
    value_text = escape(value_text)

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20" '
        f'role="img" aria-label="{aria_label}">\n'
        f"  <title>{caption}</title>\n"
        f'  <linearGradient id="b" x2="0" y2="100%">\n'
        f'    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\n'
        f'    <stop offset="1" stop-opacity=".1"/>\n'
        f"  </linearGradient>\n"
        f'  <mask id="a"><rect width="{total_width}" height="20" rx="3" fill="#fff"/></mask>\n'
        f'  <g mask="url(#a)">\n'
        f'    <rect width="{label_width}" height="20" fill="#555"/>\n'
        f'    <rect x="{label_width}" width="{value_width}" height="20" fill="{color}"/>\n'
        f'    <rect width="{total_width}" height="20" fill="url(#b)"/>\n'
        f"  </g>\n"
        f'  <g fill="#fff" text-anchor="middle" '
        f'font-family="DejaVu Sans,Verdana,Geneva,sans-serif" font-size="11">\n'
        f'    <text x="{label_width / 2}" y="14">{label}</text>\n'
        f'    <text x="{label_width + value_width / 2}" y="14">{value_text}</text>\n'
        f"  </g>\n"
        f"</svg>\n"
    )


__all__ = ["render_posture_badge"]
