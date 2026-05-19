"""QueryService: execute a named query against a graph and format the result."""

from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass
from typing import Literal

from appsec_kg.domain.query_definitions import (
    QUERY_CATALOG,
    QueryDefinition,
    QueryRow,
    list_queries,
)
from appsec_kg.errors import UnknownQueryError  # re-exported for legacy imports
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph

Format = Literal["table", "json", "markdown", "csv"]

__all__ = [
    "Format",
    "QueryResult",
    "QueryService",
    "UnknownQueryError",
]


@dataclass
class QueryResult:
    definition: QueryDefinition
    rows: list[QueryRow]

    def to_json(self) -> str:
        return json.dumps(
            {
                "query": self.definition.name,
                "description": self.definition.description,
                "columns": self.definition.columns,
                "row_count": len(self.rows),
                "rows": self.rows,
            },
            indent=2,
            ensure_ascii=False,
        )

    def to_markdown(self) -> str:
        cols = self.definition.columns
        parts = [
            f"# {self.definition.name}",
            "",
            f"{self.definition.description}",
            "",
            f"Rows: **{len(self.rows)}** | Severity: **{self.definition.severity.value}**",
            "",
        ]
        if not self.rows:
            parts.append("_No rows matched this query._")
            return "\n".join(parts) + "\n"
        parts.append("| " + " | ".join(cols) + " |")
        parts.append("| " + " | ".join(["---"] * len(cols)) + " |")
        for row in self.rows:
            cells = [_format_cell(row.get(col)) for col in cols]
            parts.append("| " + " | ".join(cells) + " |")
        return "\n".join(parts) + "\n"

    def to_csv(self) -> str:
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=self.definition.columns, extrasaction="ignore")
        writer.writeheader()
        for row in self.rows:
            writer.writerow({col: _format_cell(row.get(col)) for col in self.definition.columns})
        return buffer.getvalue()


def _format_cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


class QueryService:
    """Executes named queries with output-format support."""

    def run(self, graph: SecurityGraph, query_name: str) -> QueryResult:
        # Look up first in the built-in catalog, then in the union with plugins.
        definition = QUERY_CATALOG.get(query_name)
        if definition is None:
            for plugin_def in list_queries():
                if plugin_def.name == query_name:
                    definition = plugin_def
                    break
        if definition is None:
            valid = ", ".join(q.name for q in list_queries())
            raise UnknownQueryError(f"unknown query {query_name!r}. Valid queries: {valid}")
        rows = definition.runner(graph)
        return QueryResult(definition=definition, rows=rows)

    def run_all(self, graph: SecurityGraph) -> list[QueryResult]:
        return [self.run(graph, definition.name) for definition in list_queries()]

    def list(self) -> list[QueryDefinition]:
        return list_queries()
