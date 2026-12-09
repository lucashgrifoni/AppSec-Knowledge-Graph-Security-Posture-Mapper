"""Typer CLI entrypoint for appsec-kg."""

from __future__ import annotations

import functools
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, NoReturn

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from appsec_kg import __version__
from appsec_kg.application.diff_service import (
    DiffService,
    diff_exit_code,
    parse_fail_on,
    render_diff_table,
)
from appsec_kg.application.explain_service import ExplainService
from appsec_kg.application.gate_service import (
    GateService,
    ingested_without_findings_source,
    load_policy,
    policy_rule_lines,
    render_gate_table,
)
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.query_service import QueryResult, QueryService
from appsec_kg.application.report_service import ReportService
from appsec_kg.application.scoring_service import (
    GROUP_DIMENSIONS,
    ScoringService,
    group_scores,
)
from appsec_kg.application.workspace import WorkspaceLayout
from appsec_kg.domain.config import ScoringConfig, load_config
from appsec_kg.domain.scoring import ApplicationScore, GroupedScore
from appsec_kg.errors import AppSecKgError, ExportError, WorkspaceError
from appsec_kg.infrastructure.exporters.badge_exporter import render_posture_badge
from appsec_kg.infrastructure.exporters.csv_exporter import export_csv_bundle
from appsec_kg.infrastructure.exporters.html_exporter import render_html_report
from appsec_kg.observability import bind_run_context, clear_context
from appsec_kg.observability import configure as configure_logging

app = typer.Typer(
    name="appsec-kg",
    help=(
        "AppSec Knowledge Graph / Security Posture Mapper. "
        "CLI-first MVP for ingesting local AppSec/DevSecOps artifacts, "
        "building a risk graph, running pre-packaged queries, "
        "calculating explainable posture scores, and exporting reports."
    ),
    no_args_is_help=True,
    add_completion=False,
)

console = Console()
error_console = Console(stderr=True)

_EXIT_CODE_BY_ERROR_CODE: dict[str, int] = {
    "WORKSPACE_ERROR": 2,
    "WORKSPACE_NOT_FOUND": 2,
    "PARSE_ERROR": 2,
    "INGEST_ERROR": 1,
    "QUERY_ERROR": 2,
    "UNKNOWN_QUERY": 2,
    "GRAPH_NOT_FOUND": 2,
    "SCORING_ERROR": 1,
    # An output file that cannot be written. Never 1: from `diff` and `gate` that means
    # "regression detected" / "policy violated", which a failed write says nothing about.
    "EXPORT_ERROR": 2,
    # A missing or malformed policy is a configuration error like any other (2).
    # Code 3 is reserved for "the gate ran but could not evaluate anything", which a
    # pipeline must not confuse with 1 ("evaluated, and the policy was violated").
    "GATE_ERROR": 2,
    "GATE_NOT_EVALUATED": 3,
    "DIFF_ERROR": 1,
    "VALIDATION_ERROR": 1,
    "ENTITY_NOT_FOUND": 2,
    "INVALID_OUTPUT_PATH": 2,
    "CONFIG_ERROR": 2,
}


# Set by the root callback from `--config`; loaded on first use inside a command, so a
# bad file is reported through the command's error handler as CONFIG_ERROR (exit 2).
_scoring_config_path: Path | None = None
_scoring_config: ScoringConfig | None = None


def _set_scoring_config(path: Path | None) -> None:
    global _scoring_config_path, _scoring_config
    _scoring_config_path = path
    _scoring_config = None


def _scoring() -> ScoringService:
    """A ScoringService built from `--config`, or from the built-in model without it."""
    global _scoring_config
    if _scoring_config_path is None:
        return ScoringService()
    if _scoring_config is None:
        if not _scoring_config_path.is_file():
            raise AppSecKgError(
                f"config file not found: {_scoring_config_path}",
                code="CONFIG_ERROR",
                hint="Pass an existing appsec-kg.config.yaml, or drop --config to use "
                "the built-in scoring model.",
            )
        _scoring_config = load_config(_scoring_config_path).scoring
    return ScoringService(config=_scoring_config)


def _emit(payload: str) -> None:
    """Write an already-rendered payload to stdout verbatim, ending with one newline.

    Deliberately bypasses `console`: `rich.Console.print` word-wraps at the terminal
    width and interprets ``[tag]`` sequences as console markup. Both corrupt output
    that is meant to be consumed rather than read - wrapping injects raw newlines
    inside JSON string values (making `--format json` unparseable), and markup
    parsing silently deletes the ``[rule_type]`` / ``[kind]`` markers from the gate
    and diff tables. Encoding is forced to UTF-8 so payloads built with
    ``ensure_ascii=False`` survive a non-UTF-8 console codepage.
    """
    text = payload if payload.endswith("\n") else payload + "\n"
    stream = sys.stdout
    buffer = getattr(stream, "buffer", None)
    if buffer is None:  # pragma: no cover - stream without a binary layer
        stream.write(text)
        stream.flush()
        return
    stream.flush()
    buffer.write(text.encode("utf-8"))
    buffer.flush()


def _status(message: str) -> None:
    """Print a progress/confirmation notice on stderr, keeping stdout payload-only.

    `gate --format json --sarif-out ...` used to append its "sarif written" notice to
    stdout right after the JSON document, so the stream stopped being parseable. Notices
    are not the requested output, so they belong on stderr for every command.
    """
    error_console.print(message)


def _same_file(a: Path, b: Path) -> bool:
    """True when ``a`` and ``b`` name one file.

    ``resolve()`` alone sees two names for one file as two files: a hard link, or another
    letter case on a case-insensitive file system that does not canonicalize it (macOS).
    `samefile()` compares the files themselves, but needs both to exist.

    Python 3.12's `exists()` re-raises EACCES (3.13 returns False). A path that cannot be
    stat'ed falls back to comparing names: it cannot be opened either, so the write that
    follows reports the error.
    """
    try:
        if a.exists() and b.exists():
            return a.samefile(b)
    except OSError:
        pass
    return a.resolve() == b.resolve()


def _guard_output_path(out: Path, *sources: Path, option: str = "--out") -> None:
    """Refuse to write output over a file the command reads, or onto a directory.

    ``appsec-kg query ./build/graph.json <q> --out ./build/graph.json`` is an easy slip
    - both arguments are the same kind of path - and it used to overwrite the graph with
    the query result, exit 0, and print "wrote ...". A directory target used to surface
    as a bare `PermissionError`, which sends the user after file ACLs instead.
    """
    try:
        is_dir = out.is_dir()
        clash = next((s for s in sources if _same_file(out, s)), None)
    except OSError:
        # Python 3.12 re-raises EACCES from `is_dir()` (e.g. `--out /root/x.json` as a
        # non-root user). A path that cannot be stat'ed cannot be opened either: the write
        # reports it as EXPORT_ERROR (exit 2) instead of a traceback with exit 1.
        return
    if is_dir:
        raise ExportError(
            f"{option} must be a file path, not a directory: {out}",
            code="INVALID_OUTPUT_PATH",
            hint=f"Pass a file name, e.g. {option} ./reports/result.json.",
        )
    if clash is not None:
        raise ExportError(
            f"{option} would overwrite an input of this command: {clash}",
            code="INVALID_OUTPUT_PATH",
            hint="Write the output somewhere else; appsec-kg never overwrites a file it reads.",
        )


def _write_payload(
    out: Path, payload: str, *, sources: tuple[Path, ...] = (), option: str = "--out"
) -> None:
    """Write a rendered payload to ``out`` byte-identically to what `_emit` would print.

    Every file the CLI writes goes through here, so each one gets the same guard and the
    same bytes on every platform. Uses ``newline=""`` so the text layer performs no newline
    translation. Without it, Windows rewrites every ``\\n`` as ``\\r\\n``, which turns the
    ``\\r\\n`` terminators the `csv` module already emits into ``\\r\\r\\n`` and corrupts
    the CSV.
    """
    _guard_output_path(out, *sources, option=option)
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        with out.open("w", encoding="utf-8", newline="") as handle:
            handle.write(payload)
    except OSError as exc:
        raise _write_error(out, exc) from exc


def _write_error(out: Path, exc: OSError) -> ExportError:
    return ExportError(
        f"could not write {out}: {exc}",
        hint="Pass a path whose parent directory can be created and written to.",
    )


def _handle_error(exc: AppSecKgError) -> NoReturn:
    """Render an AppSecKgError consistently and exit with its mapped code.

    Messages echo input values, so they are escaped: Rich would otherwise read `[/x]` in a
    value as a closing tag (MarkupError, a traceback) and swallow `[bold]`.
    """
    error_console.print(f"[bold red]\\[{exc.code}][/bold red] {escape(str(exc))}")
    if exc.hint:
        error_console.print(f"[dim]hint: {escape(exc.hint)}[/dim]")
    exit_code = _EXIT_CODE_BY_ERROR_CODE.get(exc.code, 1)
    raise typer.Exit(code=exit_code)


def cli_error_handler(func: Callable[..., Any]) -> Callable[..., Any]:
    """Wrap a Typer command so any AppSecKgError is rendered uniformly."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except AppSecKgError as exc:
            _handle_error(exc)

    return wrapper


def _print_version(value: bool) -> None:
    if value:
        console.print(f"appsec-kg {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(  # noqa: ARG001
        False,
        "--version",
        help="Show the appsec-kg version and exit.",
        callback=_print_version,
        is_eager=True,
    ),
    log_format: str = typer.Option(
        "auto",
        "--log-format",
        help="Log format: auto (TTY -> console, otherwise JSON), console, or json.",
        case_sensitive=False,
    ),
    log_level: str = typer.Option(
        "INFO",
        "--log-level",
        help="Log level: DEBUG, INFO, WARNING, ERROR, CRITICAL.",
        case_sensitive=False,
    ),
    config: Path | None = typer.Option(
        None,
        "--config",
        help="appsec-kg.config.yaml with scoring weights, caps, bonuses, EPSS thresholds "
        "and required control families. Without it the built-in scoring model applies.",
    ),
) -> None:
    """AppSec Knowledge Graph / Security Posture Mapper."""
    fmt = log_format.lower()
    if fmt not in ("auto", "console", "json"):
        raise typer.BadParameter(
            f"--log-format must be one of auto|console|json, got {log_format!r}"
        )
    # Validated like --log-format. An unchecked value used to resolve through
    # `getattr(logging, value.upper(), INFO)`: most typos silently downgraded to INFO
    # (so `--log-level DEBGU` quietly produced no debug output), while a name that
    # happens to exist on the logging module - `BASIC_FORMAT` - crashed setLevel.
    level = log_level.upper()
    if level not in ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"):
        raise typer.BadParameter(
            f"--log-level must be one of DEBUG|INFO|WARNING|ERROR|CRITICAL, got {log_level!r}"
        )
    configure_logging(level=level, format=fmt)
    clear_context()
    bind_run_context()
    _set_scoring_config(config)


@app.command("version")
def version_cmd() -> None:
    """Print the installed appsec-kg version and exit."""
    console.print(f"appsec-kg {__version__}")


@app.command("init")
def init_cmd(
    workspace: Path = typer.Argument(
        ...,
        help="Path to the workspace directory to scaffold.",
    ),
) -> None:
    """Create the standard workspace folder layout (no-op if it already exists)."""
    target = workspace.resolve()
    target.mkdir(parents=True, exist_ok=True)
    layout = WorkspaceLayout(root=target)
    for directory in [
        layout.catalog_dir,
        layout.pipelines_file.parent,
        layout.findings_dir,
        layout.sbom_dir,
        layout.controls_dir,
        layout.releases_file.parent,
    ]:
        directory.mkdir(parents=True, exist_ok=True)
    _status(f"[green]workspace ready:[/green] {target}")


@app.command("validate")
@cli_error_handler
def validate_cmd(
    workspace: Path = typer.Argument(..., help="Workspace root directory."),
) -> None:
    """Parse every file in the workspace and report files found / missing / invalid."""
    service = IngestService()
    try:
        bundle = service.ingest(workspace)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="WORKSPACE_NOT_FOUND",
            hint="Run `appsec-kg init <path>` to scaffold the layout.",
        ) from exc

    layout = WorkspaceLayout(root=workspace.resolve())
    _print_file_inventory(layout)
    _print_counts(bundle.counts())
    _print_issues(bundle.issues)

    if bundle.has_errors():
        raise typer.Exit(code=1)


@app.command("ingest")
@cli_error_handler
def ingest_cmd(
    workspace: Path = typer.Argument(..., help="Workspace root directory."),
    out: Path = typer.Option(
        Path("build/graph.json"),
        "--out",
        "-o",
        help="Path for the generated graph.json file.",
    ),
    epss_feed: Path | None = typer.Option(
        None,
        "--epss-feed",
        help=(
            "Optional EPSS v4 snapshot (FIRST.org CSV or JSON) to enrich "
            "vulnerabilities with exploit probability."
        ),
    ),
    kev_feed: Path | None = typer.Option(
        None,
        "--kev-feed",
        help=("Optional CISA KEV catalog JSON to flag known-exploited vulnerabilities."),
    ),
    opencre_cache: Path | None = typer.Option(
        None,
        "--opencre-cache",
        help="Optional offline OpenCRE snapshot to map controls to ASVS/NIST/ISO IDs.",
    ),
) -> None:
    """Ingest a workspace and write a deterministic graph.json."""
    ingest_service = IngestService()
    try:
        bundle = ingest_service.ingest(
            workspace,
            epss_feed_path=epss_feed,
            kev_feed_path=kev_feed,
            opencre_cache_path=opencre_cache,
        )
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="WORKSPACE_NOT_FOUND",
            hint="Run `appsec-kg init <path>` to scaffold the layout.",
        ) from exc

    if bundle.has_errors():
        error_console.print(
            "[red]ingest aborted: workspace has validation errors "
            "(run `appsec-kg validate` to inspect them).[/red]"
        )
        raise typer.Exit(code=1)

    layout = WorkspaceLayout(root=workspace.resolve())
    feeds = (p for p in (epss_feed, kev_feed, opencre_cache) if p is not None)
    _guard_output_path(out, *layout.fixed_files(), *layout.discovered_files(), *feeds)
    graph_service = GraphService()
    graph = graph_service.build(bundle)
    try:
        written_path = graph_service.export(
            graph,
            output_path=out.resolve(),
            bundle=bundle,
            workspace_root=str(workspace.resolve()),
        )
    except OSError as exc:
        raise _write_error(out, exc) from exc
    _status(
        f"[green]graph written[/green] nodes={len(graph.entities)} "
        f"edges={len(graph.relationships)} path={written_path}"
    )


def _print_file_inventory(layout: WorkspaceLayout) -> None:
    table = Table(title="Workspace files", show_lines=False)
    table.add_column("Path", no_wrap=False)
    table.add_column("Status")

    for path in layout.fixed_files():
        status = "[green]found[/green]" if path.is_file() else "[yellow]missing[/yellow]"
        table.add_row(escape(layout.relative(path)), status)
    # Scanner output, SPDX, OSV and VEX were parsed and counted but never listed here.
    for path in layout.discovered_files():
        table.add_row(escape(layout.relative(path)), "[green]found[/green]")
    console.print(table)


def _print_counts(counts: dict[str, int]) -> None:
    table = Table(title="Parsed entities", show_lines=False)
    table.add_column("Kind")
    table.add_column("Count", justify="right")
    for key in sorted(counts):
        table.add_row(key, str(counts[key]))
    console.print(table)


def _print_issues(issues) -> None:  # noqa: ANN001 - accepts Sequence[ValidationIssue]
    if not issues:
        console.print("[green]No validation issues.[/green]")
        return
    errors = sum(1 for i in issues if i.level == "error")
    warnings = sum(1 for i in issues if i.level == "warning")
    infos = sum(1 for i in issues if i.level == "info")

    table = Table(title=f"Validation ({errors} errors, {warnings} warnings, {infos} info)")
    table.add_column("Level")
    table.add_column("Code")
    table.add_column("Path")
    table.add_column("Entity")
    table.add_column("Message")
    for issue in issues:
        color = {"error": "red", "warning": "yellow", "info": "blue"}[issue.level]
        # Cells are markup too; ids, paths and messages carry workspace values.
        table.add_row(
            f"[{color}]{issue.level}[/{color}]",
            escape(issue.code),
            escape(issue.source_path or ""),
            escape(issue.entity_id or ""),
            escape(issue.message),
        )
    console.print(table)


@app.command("query")
@cli_error_handler
def query_cmd(
    graph_path: Path = typer.Argument(..., help="Path to a graph.json produced by `ingest`."),
    query_name: str = typer.Argument(..., help="Name of the query in the catalog."),
    fmt: str = typer.Option(
        "table",
        "--format",
        "-f",
        help="Output format: table, json, markdown, csv.",
        case_sensitive=False,
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Write the output to a file instead of stdout.",
    ),
) -> None:
    """Run a pre-packaged query against a graph.json file."""
    service = QueryService()
    graph_service = GraphService()
    try:
        graph = graph_service.load(graph_path)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` to produce a graph.json first.",
        ) from exc
    result = service.run(graph, query_name)

    fmt_norm = fmt.lower()
    if fmt_norm == "table":
        if out is not None:
            raise typer.BadParameter(
                "--out is not supported with --format table (there is no payload to "
                "write); use --format json, markdown or csv"
            )
        _render_table(result)
        return

    payload = _render_text(result, fmt_norm)
    if out is not None:
        _write_payload(out, payload, sources=(graph_path,))
        _status(f"[green]wrote[/green] {out}")
    else:
        _emit(payload)


@app.command("list-queries")
def list_queries_cmd() -> None:
    """Print the catalog of available queries."""
    table = Table(title="Query catalog")
    table.add_column("Name")
    table.add_column("Severity")
    table.add_column("Columns", overflow="fold")
    table.add_column("Description", overflow="fold")
    for definition in QueryService().list():
        table.add_row(
            definition.name,
            definition.severity.value,
            ", ".join(definition.columns),
            definition.description,
        )
    console.print(table)


def _render_table(result: QueryResult) -> None:
    table = Table(
        title=(
            f"{result.definition.name} "
            f"({len(result.rows)} rows, severity={result.definition.severity.value})"
        )
    )
    for col in result.definition.columns:
        table.add_column(col, overflow="fold")
    for row in result.rows:
        table.add_row(*[_format_table_cell(row.get(col)) for col in result.definition.columns])
    console.print(table)
    if not result.rows:
        console.print("[dim]No rows matched.[/dim]")


def _format_table_cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _render_text(result: QueryResult, fmt: str) -> str:
    if fmt == "json":
        return result.to_json()
    if fmt == "markdown":
        return result.to_markdown()
    if fmt == "csv":
        return result.to_csv()
    raise typer.BadParameter(f"unsupported --format {fmt!r} (use table, json, markdown, csv)")


@app.command("score")
@cli_error_handler
def score_cmd(
    graph_path: Path = typer.Argument(..., help="Path to a graph.json produced by `ingest`."),
    by: str = typer.Option(
        "application",
        "--by",
        help="Dimension: application (default), owner, environment, exposure, criticality.",
    ),
    fmt: str = typer.Option(
        "table",
        "--format",
        "-f",
        help="Output format: table, json, markdown.",
        case_sensitive=False,
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help="Write the output to a file instead of stdout.",
    ),
) -> None:
    """Compute an explainable posture score, per application or grouped by a dimension."""
    by_norm = by.lower()
    valid_dims = ("application", *GROUP_DIMENSIONS)
    if by_norm not in valid_dims:
        raise typer.BadParameter(f"--by must be one of: {', '.join(valid_dims)}")
    try:
        graph = GraphService().load(graph_path)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` to produce a graph.json first.",
        ) from exc
    scores = _scoring().score_applications(graph)
    fmt_norm = fmt.lower()

    # `--format table` renders straight to the console and has no payload to write, so
    # `--out` used to be accepted and then silently ignored: exit 0, no file, and a
    # downstream step publishing a stale or missing artifact with no signal.
    if fmt_norm == "table" and out is not None:
        raise typer.BadParameter(
            "--out is not supported with --format table (there is no payload to write); "
            "use --format json or markdown"
        )

    if by_norm == "application":
        if fmt_norm == "table":
            _render_scores_table(scores)
            return
        if fmt_norm == "json":
            payload = json.dumps(
                {"scores": [s.to_dict() for s in scores]}, indent=2, ensure_ascii=False
            )
        elif fmt_norm == "markdown":
            payload = _render_scores_markdown(scores)
        else:
            raise typer.BadParameter(
                f"unsupported --format {fmt!r} for score (use table, json, markdown)"
            )
    else:
        groups = group_scores(graph, scores, by_norm)
        if fmt_norm == "table":
            _render_grouped_table(groups, by_norm)
            return
        if fmt_norm == "json":
            payload = json.dumps(
                {"by": by_norm, "groups": [g.to_dict() for g in groups]},
                indent=2,
                ensure_ascii=False,
            )
        elif fmt_norm == "markdown":
            payload = _render_grouped_markdown(groups, by_norm)
        else:
            raise typer.BadParameter(
                f"unsupported --format {fmt!r} for score (use table, json, markdown)"
            )

    if out is not None:
        _write_payload(out, payload, sources=(graph_path,))
        _status(f"[green]wrote[/green] {out}")
    else:
        _emit(payload)


def _render_scores_table(scores: list[ApplicationScore]) -> None:
    table = Table(title="Posture scores (per application)")
    table.add_column("Application")
    table.add_column("Criticality")
    table.add_column("Exposure")
    table.add_column("Score", justify="right")
    table.add_column("Grade")
    table.add_column("Top factor", overflow="fold")
    for score in scores:
        top_factor = ""
        if score.negative_factors:
            f = min(score.negative_factors, key=lambda f: f.impact)
            top_factor = f"{f.rule_id} {f.sign()}{f.impact}: {f.description}"
        elif score.positive_factors:
            f = max(score.positive_factors, key=lambda f: f.impact)
            top_factor = f"{f.rule_id} {f.sign()}{f.impact}: {f.description}"
        table.add_row(
            score.application_name,
            score.criticality,
            score.exposure,
            str(score.score()),
            score.grade(),
            top_factor,
        )
    console.print(table)


def _render_scores_markdown(scores: list[ApplicationScore]) -> str:
    lines = ["# Posture scores", "", "## Summary", ""]
    lines.append("| Application | Criticality | Exposure | Score | Grade |")
    lines.append("| --- | --- | --- | --- | --- |")
    for s in scores:
        lines.append(
            f"| {s.application_name} | {s.criticality} | {s.exposure} | {s.score()} | {s.grade()} |"
        )
    lines.append("")
    for score in scores:
        lines.append(f"## {score.application_name} - score {score.score()} (grade {score.grade()})")
        lines.append("")
        lines.append(
            f"Base **{score.base}** + bonuses **{score.applied_positive()}** "
            f"(raw {score.raw_positive()}, cap {score.bonus_cap}) + penalties **{score.raw_negative()}** = **{score.score()}**."
        )
        lines.append("")
        if score.positive_factors:
            lines.append("### Positive factors")
            lines.append("")
            lines.append("| Rule | Impact | Entity | Description |")
            lines.append("| --- | --- | --- | --- |")
            for f in score.positive_factors:
                lines.append(
                    f"| {f.rule_id} | +{f.impact} | {f.related_entity_id or ''} | {f.description} |"
                )
            lines.append("")
        if score.negative_factors:
            lines.append("### Negative factors")
            lines.append("")
            lines.append("| Rule | Impact | Entity | Description |")
            lines.append("| --- | --- | --- | --- |")
            for f in score.negative_factors:
                lines.append(
                    f"| {f.rule_id} | {f.impact} | {f.related_entity_id or ''} | {f.description} |"
                )
            lines.append("")
    return "\n".join(lines) + "\n"


def _render_grouped_table(groups: list[GroupedScore], dimension: str) -> None:
    table = Table(title=f"Posture by {dimension}")
    table.add_column(dimension.capitalize())
    table.add_column("Apps", justify="right")
    table.add_column("Worst grade")
    table.add_column("Avg", justify="right")
    table.add_column("Min", justify="right")
    table.add_column("Max", justify="right")
    for g in groups:
        table.add_row(
            g.group_label,
            str(g.app_count),
            g.worst_grade,
            str(g.average_score),
            str(g.min_score),
            str(g.max_score),
        )
    console.print(table)


def _render_grouped_markdown(groups: list[GroupedScore], dimension: str) -> str:
    title = dimension.capitalize()
    lines = [
        f"# Posture by {dimension}",
        "",
        f"| {title} | Apps | Worst grade | Avg | Min | Max |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for g in groups:
        lines.append(
            f"| {g.group_label} | {g.app_count} | {g.worst_grade} | "
            f"{g.average_score} | {g.min_score} | {g.max_score} |"
        )
    return "\n".join(lines) + "\n"


@app.command("report")
@cli_error_handler
def report_cmd(
    graph_path: Path = typer.Argument(..., help="Path to a graph.json produced by `ingest`."),
    fmt: str = typer.Option(
        "markdown",
        "--format",
        "-f",
        help="Output format: markdown or html.",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help=(
            "Path for the rendered report [default: reports/security-posture-report.md, "
            "or .html with --format html]."
        ),
    ),
) -> None:
    """Render the full posture report (Markdown or self-contained HTML)."""
    fmt_norm = fmt.lower()
    if fmt_norm not in ("markdown", "html"):
        raise typer.BadParameter(f"unsupported --format {fmt!r} (use markdown or html)")
    if out is None:
        suffix = "html" if fmt_norm == "html" else "md"
        out = Path(f"reports/security-posture-report.{suffix}")
    try:
        graph = GraphService().load(graph_path)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` to produce a graph.json first.",
        ) from exc
    body = (
        render_html_report(graph, scoring=_scoring())
        if fmt_norm == "html"
        else ReportService(scoring_service=_scoring()).render_markdown(graph)
    )
    _write_payload(out, body, sources=(graph_path,))
    _status(f"[green]report written[/green] {out.resolve()}")


@app.command("export")
@cli_error_handler
def export_cmd(
    graph_path: Path = typer.Argument(..., help="Path to a graph.json produced by `ingest`."),
    fmt: str = typer.Option(
        "csv",
        "--format",
        "-f",
        help="Output format: csv or json.",
    ),
    out: Path | None = typer.Option(
        None,
        "--out",
        "-o",
        help=(
            "Destination directory for CSVs [default: reports/csv], "
            "or file path for JSON [default: reports/graph.json]."
        ),
    ),
) -> None:
    """Export CSVs (or a consolidated JSON) suitable for sharing with stakeholders."""
    fmt_norm = fmt.lower()
    try:
        graph = GraphService().load(graph_path)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` to produce a graph.json first.",
        ) from exc
    if fmt_norm == "csv":
        out_dir = (out if out is not None else Path("reports/csv")).resolve()
        try:
            # Inside the try: Python 3.12's `exists()` re-raises EACCES.
            if out_dir.exists() and not out_dir.is_dir():
                raise ExportError(
                    f"--out must be a directory for --format csv, not a file: {out_dir}",
                    code="INVALID_OUTPUT_PATH",
                    hint="Pass a directory, e.g. --out ./reports/csv.",
                )
            out_dir.mkdir(parents=True, exist_ok=True)
            written = export_csv_bundle(graph, out_dir, scoring=_scoring())
        except OSError as exc:
            raise _write_error(out_dir, exc) from exc
        _status(f"[green]wrote {len(written)} CSV files[/green] under {out_dir}")
        for path in written:
            _status(f"  - {path.relative_to(out_dir).as_posix()}")
    elif fmt_norm == "json":
        target = out if out is not None else Path("reports/graph.json")
        # The graph.json itself is the canonical JSON export: its text is copied as is,
        # with LF line endings on every platform.
        _write_payload(target, graph_path.read_text(encoding="utf-8"), sources=(graph_path,))
        _status(f"[green]wrote[/green] {target.resolve()}")
    else:
        raise typer.BadParameter(f"unsupported --format {fmt!r} (use csv or json)")


@app.command("diff")
@cli_error_handler
def diff_cmd(
    base: Path = typer.Argument(..., help="Path to the baseline graph.json."),
    head: Path = typer.Argument(..., help="Path to the new graph.json."),
    fmt: str = typer.Option(
        "table",
        "--format",
        "-f",
        help="Output format: table, json, markdown.",
        case_sensitive=False,
    ),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Write output to a file instead of stdout."
    ),
    fail_on: str = typer.Option(
        "regressions",
        "--fail-on",
        help="Exit non-zero policy: never | regressions | any-change.",
    ),
) -> None:
    """Compare two graph.json snapshots and report regressions and score deltas."""
    # BadParameter (exit 2), not DiffError (exit 1): exit 1 from `diff` means "regression
    # detected", so a typo like `--fail-on regression` used to report a regression that
    # never happened. Matches how --format and --by already classify a bad enum value.
    try:
        mode = parse_fail_on(fail_on)
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    try:
        result = DiffService(scoring=_scoring()).diff(base, head)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` to produce both base and head graphs first.",
        ) from exc

    fmt_norm = fmt.lower()
    if fmt_norm == "table":
        payload = render_diff_table(result)
    elif fmt_norm == "json":
        payload = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    elif fmt_norm == "markdown":
        payload = result.to_markdown()
    else:
        raise typer.BadParameter(f"unsupported --format {fmt!r} (use table, json, markdown)")

    if out is not None:
        _write_payload(out, payload, sources=(base, head))
        _status(f"[green]wrote[/green] {out.resolve()}")
    else:
        _emit(payload)

    code = diff_exit_code(result, mode)
    if code != 0:
        raise typer.Exit(code=code)


@app.command("gate")
@cli_error_handler
def gate_cmd(
    graph_path: Path = typer.Argument(..., help="Path to a graph.json produced by `ingest`."),
    policy: Path = typer.Option(
        Path("gate.yaml"),
        "--policy",
        "-p",
        help="Path to the gate policy YAML.",
    ),
    fmt: str = typer.Option(
        "table",
        "--format",
        "-f",
        help="Output format: table, json, markdown.",
        case_sensitive=False,
    ),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Write output to a file instead of stdout."
    ),
    sarif_out: Path | None = typer.Option(
        None,
        "--sarif-out",
        help="Optional path to also write a SARIF 2.1.0 file (one result per violation).",
    ),
    allow_empty: bool = typer.Option(
        False,
        "--allow-empty-graph",
        help=(
            "Report PASS even when the graph has no entities, the policy has no rules, "
            "a min_score / policy_coverage_min rule finds no application to measure, or "
            "a max_severity rule runs on a graph ingested with no findings file. "
            "Off by default: an unevaluated gate fails closed."
        ),
    ),
) -> None:
    """Apply a CI policy to a graph.json and exit non-zero on any violation."""
    try:
        graph, metadata = GraphService().load_with_metadata(graph_path)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` to produce a graph.json first.",
        ) from exc

    gate_policy = load_policy(policy)
    result = GateService(scoring_service=_scoring()).evaluate(
        graph,
        gate_policy,
        allow_empty=allow_empty,
        no_findings_source=ingested_without_findings_source(metadata),
    )

    fmt_norm = fmt.lower()
    if fmt_norm == "table":
        payload = render_gate_table(result)
    elif fmt_norm == "json":
        payload = json.dumps(result.to_dict(), indent=2, ensure_ascii=False)
    elif fmt_norm == "markdown":
        payload = result.to_markdown()
    else:
        raise typer.BadParameter(f"unsupported --format {fmt!r} (use table, json, markdown)")

    # Check both targets before writing either, so a bad --sarif-out cannot leave a fresh
    # --out behind, and the SARIF file cannot overwrite the payload written a moment before.
    inputs = (graph_path, policy)
    if out is not None:
        _guard_output_path(out, *inputs)
    if sarif_out is not None:
        _guard_output_path(sarif_out, *inputs, option="--sarif-out")
        if out is not None and _same_file(out, sarif_out):
            raise ExportError(
                f"--out and --sarif-out name the same file: {sarif_out}",
                code="INVALID_OUTPUT_PATH",
                hint="Give the SARIF file its own path, e.g. --sarif-out ./reports/gate.sarif.",
            )

    if out is not None:
        _write_payload(out, payload, sources=inputs)
        _status(f"[green]wrote[/green] {out.resolve()}")
    else:
        _emit(payload)

    if sarif_out is not None:
        sarif = json.dumps(
            result.to_sarif(policy, policy_rule_lines(policy)), indent=2, ensure_ascii=False
        )
        _write_payload(sarif_out, sarif, sources=inputs, option="--sarif-out")
        _status(f"[green]sarif written[/green] {sarif_out.resolve()}")

    if not result.passed:
        raise typer.Exit(code=1)


@app.command("explain")
@cli_error_handler
def explain_cmd(
    graph_path: Path = typer.Argument(..., help="Path to a graph.json produced by `ingest`."),
    entity_id: str = typer.Argument(
        ..., help="The entity id to explain (e.g. 'app:payments-api')."
    ),
    fmt: str = typer.Option(
        "markdown",
        "--format",
        "-f",
        help="Output format: markdown or json.",
        case_sensitive=False,
    ),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Write output to a file instead of stdout."
    ),
) -> None:
    """Drill-down: every fact and score factor that touches an entity."""
    try:
        graph = GraphService().load(graph_path)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` to produce a graph.json first.",
        ) from exc

    result = ExplainService(scoring=_scoring()).explain(graph, entity_id)

    fmt_norm = fmt.lower()
    if fmt_norm == "markdown":
        payload = result.to_markdown()
    elif fmt_norm == "json":
        payload = result.to_json()
    else:
        raise typer.BadParameter(f"unsupported --format {fmt!r} (use markdown or json)")

    if out is not None:
        _write_payload(out, payload, sources=(graph_path,))
        _status(f"[green]wrote[/green] {out.resolve()}")
    else:
        _emit(payload)


@app.command("badge")
@cli_error_handler
def badge_cmd(
    graph_path: Path = typer.Argument(..., help="Path to a graph.json produced by `ingest`."),
    out: Path = typer.Option(Path("badge.svg"), "--out", "-o", help="Path for the rendered SVG."),
    label: str = typer.Option("posture", "--label", help="Left-hand label printed on the badge."),
) -> None:
    """Generate an embeddable SVG badge from the worst posture grade."""
    try:
        graph = GraphService().load(graph_path)
    except FileNotFoundError as exc:
        raise WorkspaceError(
            str(exc),
            code="GRAPH_NOT_FOUND",
            hint="Run `appsec-kg ingest <workspace>` first.",
        ) from exc
    svg = render_posture_badge(graph, label=label, scoring=_scoring())
    _write_payload(out, svg, sources=(graph_path,))
    _status(f"[green]badge written[/green] {out.resolve()}")


if __name__ == "__main__":
    app()
