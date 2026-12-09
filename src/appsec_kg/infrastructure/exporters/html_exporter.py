"""Single-file static HTML report.

Renders the posture score plus the full query catalog into a self-contained
``report.html``: zero external assets, sortable tables (vanilla JS), and the
same data the Markdown report shows. Drag and drop into a browser or attach
to a CI run.
"""

from __future__ import annotations

import html
import json
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from appsec_kg.application.query_service import QueryService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.scoring import ApplicationScore
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

_CSS = """
body { font-family: -apple-system, Segoe UI, Roboto, sans-serif; margin: 2rem; color: #1a1a1a; }
h1, h2, h3 { color: #0a2540; }
header { border-bottom: 1px solid #ddd; padding-bottom: 1rem; margin-bottom: 1.5rem; }
.grade { display: inline-block; padding: 0.1rem 0.6rem; border-radius: 0.5rem; font-weight: bold; color: white; }
.grade-A { background: #16a34a; }
.grade-B { background: #65a30d; }
.grade-C { background: #ca8a04; }
.grade-D { background: #ea580c; }
.grade-F { background: #b91c1c; }
table { border-collapse: collapse; width: 100%; margin: 0.5rem 0 1.5rem 0; font-size: 0.9rem; }
th, td { text-align: left; padding: 0.4rem 0.6rem; border-bottom: 1px solid #eee; vertical-align: top; }
th { background: #f1f5f9; cursor: pointer; user-select: none; position: sticky; top: 0; }
th.sort-asc::after { content: " \\25B2"; }
th.sort-desc::after { content: " \\25BC"; }
tr:hover { background: #f8fafc; }
.muted { color: #64748b; }
.badge { display: inline-block; padding: 0 0.4rem; border-radius: 0.3rem; font-size: 0.8rem; background: #e2e8f0; color: #0f172a; }
.badge-critical { background: #fee2e2; color: #991b1b; }
.badge-high { background: #fef3c7; color: #92400e; }
.badge-medium { background: #e0f2fe; color: #075985; }
.badge-low { background: #dcfce7; color: #166534; }
"""

_JS = """
function sortTable(table, columnIndex) {
  const tbody = table.tBodies[0];
  const rows = Array.from(tbody.querySelectorAll('tr'));
  const header = table.tHead.rows[0].cells[columnIndex];
  const asc = !header.classList.contains('sort-asc');
  table.tHead.rows[0].querySelectorAll('th').forEach(th => th.classList.remove('sort-asc', 'sort-desc'));
  header.classList.add(asc ? 'sort-asc' : 'sort-desc');
  rows.sort((a, b) => {
    const av = a.cells[columnIndex].dataset.sort || a.cells[columnIndex].innerText;
    const bv = b.cells[columnIndex].dataset.sort || b.cells[columnIndex].innerText;
    const an = Number(av), bn = Number(bv);
    if (!isNaN(an) && !isNaN(bn)) return asc ? an - bn : bn - an;
    return asc ? av.localeCompare(bv) : bv.localeCompare(av);
  });
  rows.forEach(r => tbody.appendChild(r));
}
document.querySelectorAll('table.sortable').forEach(table => {
  table.tHead.rows[0].querySelectorAll('th').forEach((th, i) => {
    th.addEventListener('click', () => sortTable(table, i));
  });
});
"""


def _escape(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return html.escape(str(value))


def _severity_badge(value: str) -> str:
    cls = f"badge badge-{value}" if value in ("critical", "high", "medium", "low") else "badge"
    return f'<span class="{cls}">{html.escape(value)}</span>'


def _render_score_table(scores: Iterable[ApplicationScore]) -> str:
    rows = [
        f"<tr>"
        f"<td>{_escape(s.application_name)}</td>"
        f"<td>{_escape(s.criticality)}</td>"
        f"<td>{_escape(s.exposure)}</td>"
        f'<td data-sort="{s.score()}">{s.score()}</td>'
        f'<td><span class="grade grade-{s.grade()}">{s.grade()}</span></td>'
        f"</tr>"
        for s in scores
    ]
    return (
        '<table class="sortable">'
        "<thead><tr>"
        "<th>Application</th><th>Criticality</th><th>Exposure</th><th>Score</th><th>Grade</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody>"
        "</table>"
    )


def _render_factor_table(factors: list[Any], *, positive: bool) -> str:
    rows = [
        f"<tr>"
        f"<td>{_escape(f.rule_id)}</td>"
        f'<td data-sort="{f.impact}">{f.impact:+d}</td>'
        f"<td><code>{_escape(f.related_entity_id or '')}</code></td>"
        f"<td>{_escape(f.description)}</td>"
        f"</tr>"
        for f in factors
    ]
    title = "Positive factors" if positive else "Negative factors"
    return (
        f"<h4>{title}</h4>"
        '<table class="sortable">'
        "<thead><tr><th>Rule</th><th>Impact</th><th>Entity</th><th>Description</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _render_query_section(graph: SecurityGraph) -> str:
    queries = QueryService()
    parts: list[str] = []
    for result in queries.run_all(graph):
        cols = result.definition.columns
        head = "".join(f"<th>{html.escape(c)}</th>" for c in cols)
        body_rows = []
        for row in result.rows:
            cells = []
            for col in cols:
                value = row.get(col)
                if col == "severity" and isinstance(value, str):
                    cells.append(f"<td>{_severity_badge(value)}</td>")
                else:
                    cells.append(f"<td>{_escape(value)}</td>")
            body_rows.append("<tr>" + "".join(cells) + "</tr>")
        body = "".join(body_rows) or '<tr><td colspan="100" class="muted">No rows.</td></tr>'
        parts.append(
            f"<section>"
            f"<h3>{html.escape(result.definition.name)} "
            f'<span class="muted">({len(result.rows)} rows, severity={result.definition.severity.value})</span></h3>'
            f'<p class="muted">{html.escape(result.definition.description)}</p>'
            f'<table class="sortable"><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'
            f"</section>"
        )
    return "\n".join(parts)


def render_html_report(graph: SecurityGraph, *, scoring: ScoringService | None = None) -> str:
    """Render a self-contained HTML posture report."""
    scoring = scoring or ScoringService()
    scores = scoring.score_applications(graph)
    now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    detail_sections: list[str] = []
    for score in scores:
        sect = [
            "<section>",
            f"<h3>{html.escape(score.application_name)} "
            f'<span class="grade grade-{score.grade()}">{score.grade()}</span> '
            f'<span class="muted">score {score.score()}</span></h3>',
        ]
        if score.negative_factors:
            sect.append(_render_factor_table(score.negative_factors, positive=False))
        if score.positive_factors:
            sect.append(_render_factor_table(score.positive_factors, positive=True))
        sect.append("</section>")
        detail_sections.append("\n".join(sect))

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>appsec-kg posture report</title>
<style>{_CSS}</style>
</head>
<body>
<header>
  <h1>appsec-kg posture report</h1>
  <p class="muted">Generated at {now} — {len(graph.entities)} entities, {len(graph.relationships)} relationships.</p>
</header>

<section>
  <h2>Posture scores</h2>
  {_render_score_table(scores)}
</section>

<section>
  <h2>Per-application detail</h2>
  {"<br>".join(detail_sections)}
</section>

<section>
  <h2>Queries</h2>
  {_render_query_section(graph)}
</section>

<script>{_JS}</script>
<script type="application/json" id="report-metadata">{html.escape(json.dumps({"generated_at": now, "entities": len(graph.entities), "edges": len(graph.relationships)}))}</script>
</body>
</html>
"""


__all__ = ["render_html_report"]
