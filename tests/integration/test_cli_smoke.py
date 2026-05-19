"""End-to-end smoke tests for the CLI subcommands."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
runner = CliRunner()


@pytest.fixture
def graph_path(tmp_path: Path) -> Path:
    out = tmp_path / "graph.json"
    result = runner.invoke(app, ["ingest", str(DEMO), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert out.exists()
    return out


def test_version() -> None:
    result = runner.invoke(app, ["version"])
    assert result.exit_code == 0
    assert "appsec-kg" in result.output


def test_validate_demo(graph_path: Path) -> None:  # noqa: ARG001 - dependency on ingest
    result = runner.invoke(app, ["validate", str(DEMO)])
    assert result.exit_code == 0


def test_list_queries() -> None:
    result = runner.invoke(app, ["list-queries"])
    assert result.exit_code == 0
    # Rich table truncates long names per terminal width; just check the title.
    assert "Query catalog" in result.output


def test_query_table_format(graph_path: Path) -> None:
    result = runner.invoke(
        app, ["query", str(graph_path), "repositories-without-owner", "--format", "table"]
    )
    assert result.exit_code == 0


def test_query_json_to_file(graph_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "q.json"
    result = runner.invoke(
        app,
        [
            "query",
            str(graph_path),
            "repositories-without-owner",
            "--format",
            "json",
            "--out",
            str(out),
        ],
    )
    assert result.exit_code == 0
    assert out.exists()


def test_query_markdown_format(graph_path: Path) -> None:
    result = runner.invoke(
        app,
        ["query", str(graph_path), "internet-facing-critical-dependencies", "--format", "markdown"],
    )
    assert result.exit_code == 0


def test_query_csv_format(graph_path: Path) -> None:
    result = runner.invoke(
        app, ["query", str(graph_path), "critical-findings-without-control", "--format", "csv"]
    )
    assert result.exit_code == 0


def test_score_table(graph_path: Path) -> None:
    result = runner.invoke(app, ["score", str(graph_path)])
    assert result.exit_code == 0
    assert "Payments API" in result.output


def test_score_json(graph_path: Path) -> None:
    result = runner.invoke(app, ["score", str(graph_path), "--format", "json"])
    assert result.exit_code == 0


def test_score_markdown(graph_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "scores.md"
    result = runner.invoke(
        app, ["score", str(graph_path), "--format", "markdown", "--out", str(out)]
    )
    assert result.exit_code == 0
    assert out.exists()


def test_report_markdown(graph_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "report.md"
    result = runner.invoke(app, ["report", str(graph_path), "--out", str(out)])
    assert result.exit_code == 0
    assert out.exists()


def test_export_csv(graph_path: Path, tmp_path: Path) -> None:
    out_dir = tmp_path / "csv"
    result = runner.invoke(
        app, ["export", str(graph_path), "--format", "csv", "--out", str(out_dir)]
    )
    assert result.exit_code == 0
    assert out_dir.is_dir()


def test_export_json(graph_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "g.json"
    result = runner.invoke(app, ["export", str(graph_path), "--format", "json", "--out", str(out)])
    assert result.exit_code == 0
    assert out.exists()


def test_init_creates_layout(tmp_path: Path) -> None:
    target = tmp_path / "new-workspace"
    result = runner.invoke(app, ["init", str(target)])
    assert result.exit_code == 0
    assert (target / "catalog").is_dir()


def test_score_with_unsupported_by(graph_path: Path) -> None:
    result = runner.invoke(app, ["score", str(graph_path), "--by", "team"])
    assert result.exit_code != 0


def test_report_html_format(graph_path: Path, tmp_path: Path) -> None:
    out = tmp_path / "report.html"
    result = runner.invoke(app, ["report", str(graph_path), "--format", "html", "--out", str(out)])
    assert result.exit_code == 0
    assert out.exists()
    assert "<!DOCTYPE html>" in out.read_text(encoding="utf-8")


def test_report_with_unsupported_format(graph_path: Path) -> None:
    result = runner.invoke(app, ["report", str(graph_path), "--format", "pdf"])
    assert result.exit_code != 0


def test_export_with_unsupported_format(graph_path: Path) -> None:
    result = runner.invoke(app, ["export", str(graph_path), "--format", "xml"])
    assert result.exit_code != 0
