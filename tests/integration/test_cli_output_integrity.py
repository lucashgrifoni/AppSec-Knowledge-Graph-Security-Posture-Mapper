"""Integrity of what the CLI writes to stdout.

Regression cover for the output layer: machine-readable payloads used to be printed
through `rich.Console.print`, which word-wraps at the console width and parses
``[tag]`` sequences as console markup. That silently produced unparseable JSON on
stdout and stripped the ``[rule_type]`` / ``[kind]`` markers from the gate and diff
tables, while every existing smoke test still passed because they only asserted
``exit_code == 0``.

The invariant these tests lock in: for a given command and format, stdout is byte
identical to what ``--out`` writes to a file.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
POLICY = Path(__file__).resolve().parents[2] / "examples" / "gate.demo.yaml"

runner = CliRunner()


@pytest.fixture(scope="module")
def graph_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("graph") / "graph.json"
    result = runner.invoke(app, ["ingest", str(DEMO), "--out", str(out)])
    assert result.exit_code == 0, result.output
    return out


def _args(command: str, graph: Path) -> list[str]:
    """Build the argv for a command, minus the format and --out flags."""
    if command == "gate":
        return ["gate", str(graph), "--policy", str(POLICY)]
    if command == "diff":
        return ["diff", str(graph), str(graph)]
    if command == "query":
        return ["query", str(graph), "top-blast-radius-dependencies"]
    if command == "explain":
        return ["explain", str(graph), "app:payments-api"]
    if command == "score":
        return ["score", str(graph)]
    raise AssertionError(f"unmapped command {command!r}")


JSON_COMMANDS = ["score", "query", "explain", "gate", "diff"]

# (command, format) pairs the CLI supports for stdout payloads.
PAYLOAD_CASES = [
    ("score", "json"),
    ("score", "markdown"),
    ("query", "json"),
    ("query", "markdown"),
    ("query", "csv"),
    ("explain", "json"),
    ("explain", "markdown"),
    ("gate", "json"),
    ("gate", "markdown"),
    ("gate", "table"),
    ("diff", "json"),
    ("diff", "markdown"),
    ("diff", "table"),
]


@pytest.mark.parametrize("command", JSON_COMMANDS)
def test_stdout_json_is_parseable(command: str, graph_path: Path) -> None:
    """`--format json` on stdout must be valid JSON, not console-wrapped text."""
    result = runner.invoke(app, [*_args(command, graph_path), "--format", "json"])
    assert result.exit_code in (0, 1, 3), result.output  # gate/diff may exit non-zero on findings
    payload = json.loads(result.stdout)
    assert payload is not None


@pytest.mark.parametrize(("command", "fmt"), PAYLOAD_CASES)
def test_stdout_matches_out_file_byte_for_byte(
    command: str, fmt: str, graph_path: Path, tmp_path: Path
) -> None:
    """stdout and `--out` must produce identical bytes for the same command."""
    base = _args(command, graph_path)
    target = tmp_path / f"{command}-{fmt}.out"

    to_stdout = runner.invoke(app, [*base, "--format", fmt])
    to_file = runner.invoke(app, [*base, "--format", fmt, "--out", str(target)])

    assert to_file.exit_code == to_stdout.exit_code
    assert target.exists(), to_file.output

    # `_emit` guarantees exactly one trailing newline; the file keeps the raw payload.
    assert to_stdout.stdout_bytes.rstrip(b"\n") == target.read_bytes().rstrip(b"\n")


def test_gate_table_keeps_rule_type_markers(graph_path: Path) -> None:
    """Rich markup parsing used to delete the `[rule_type]` marker from gate output."""
    result = runner.invoke(
        app, ["gate", str(graph_path), "--policy", str(POLICY), "--format", "table"]
    )
    assert "[query_max]" in result.stdout or "[min_score]" in result.stdout


def test_csv_out_file_uses_single_crlf(graph_path: Path, tmp_path: Path) -> None:
    """Text-mode writing on Windows turned the csv module's CRLF into CRCRLF."""
    target = tmp_path / "rows.csv"
    result = runner.invoke(
        app,
        [
            "query",
            str(graph_path),
            "top-blast-radius-dependencies",
            "--format",
            "csv",
            "--out",
            str(target),
        ],
    )
    assert result.exit_code == 0, result.output
    raw = target.read_bytes()
    assert b"\r\r\n" not in raw
    assert b"\r\n" in raw


def test_status_notices_stay_off_stdout(graph_path: Path, tmp_path: Path) -> None:
    """`gate --format json --sarif-out` used to append its notice after the JSON."""
    sarif = tmp_path / "gate.sarif"
    result = runner.invoke(
        app,
        [
            "gate",
            str(graph_path),
            "--policy",
            str(POLICY),
            "--format",
            "json",
            "--sarif-out",
            str(sarif),
        ],
    )
    assert sarif.exists(), result.output
    json.loads(result.stdout)  # stdout must still be a single JSON document
    assert "sarif written" not in result.stdout


def test_out_notice_stays_off_stdout(graph_path: Path, tmp_path: Path) -> None:
    """Writing with `--out` must not put the confirmation line on stdout."""
    target = tmp_path / "scores.json"
    result = runner.invoke(
        app, ["score", str(graph_path), "--format", "json", "--out", str(target)]
    )
    assert result.exit_code == 0
    assert target.exists()
    assert result.stdout.strip() == ""


def test_stdout_payload_is_not_width_truncated(graph_path: Path) -> None:
    """No stdout line may be clipped to a console width; long values must survive."""
    result = runner.invoke(app, ["score", str(graph_path), "--format", "json"])
    scores = json.loads(result.stdout)["scores"]
    descriptions = [
        factor["description"]
        for app_score in scores
        for key in ("negative_factors", "positive_factors")
        for factor in app_score.get(key, [])
    ]
    assert descriptions, "demo workspace should produce score factors"
    assert any(len(d) > 80 for d in descriptions), (
        "expected at least one factor description longer than the default console width"
    )
    assert all("\n" not in d for d in descriptions)
