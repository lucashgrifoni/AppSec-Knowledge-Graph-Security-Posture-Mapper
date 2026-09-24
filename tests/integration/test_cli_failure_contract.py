"""The CLI's behaviour on bad input, and the gate's refusal to pass vacuously.

Three defect classes are pinned here:

* **The gate failed open.** A graph with no entities satisfied every rule vacuously and
  exited 0, printing green checkmarks — so any condition that emptied `graph.json` (a
  failed artifact download, a wrong workspace path, a partial checkout) turned a
  blocking merge gate green. Same for a policy carrying no rules.
* **Malformed input crashed.** A truncated or wrong-shaped `graph.json` raised a raw
  `JSONDecodeError`/`AttributeError` traceback and exited 1 — the code CI reads as
  "regression detected" rather than "bad input".
* **`--out` destroyed data.** Pointing `--out` at the input graph overwrote it, exited 0
  and printed "wrote ...".
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
POLICY = Path(__file__).resolve().parents[2] / "examples" / "gate.demo.yaml"

runner = CliRunner()

EMPTY_GRAPH = '{"schema_version": "1.0", "nodes": [], "edges": []}'


@pytest.fixture(scope="module")
def graph_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("graph") / "graph.json"
    result = runner.invoke(app, ["ingest", str(DEMO), "--out", str(out)])
    assert result.exit_code == 0, result.output
    return out


# --------------------------------------------------------------------------- gate


def test_gate_refuses_to_pass_on_an_empty_graph(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text(EMPTY_GRAPH, encoding="utf-8")

    result = runner.invoke(app, ["gate", str(empty), "--policy", str(POLICY)])

    assert result.exit_code == 3, result.output
    assert "GATE_NOT_EVALUATED" in result.output
    assert "PASS" not in result.stdout


def test_gate_allows_an_empty_graph_when_opted_in(tmp_path: Path) -> None:
    empty = tmp_path / "empty.json"
    empty.write_text(EMPTY_GRAPH, encoding="utf-8")

    result = runner.invoke(
        app, ["gate", str(empty), "--policy", str(POLICY), "--allow-empty-graph"]
    )

    assert result.exit_code == 0, result.output


def test_gate_refuses_a_policy_with_no_rules(graph_path: Path, tmp_path: Path) -> None:
    policy = tmp_path / "empty-policy.yaml"
    policy.write_text('version: "1.0"\nrules: []\n', encoding="utf-8")

    result = runner.invoke(app, ["gate", str(graph_path), "--policy", str(policy)])

    assert result.exit_code == 3, result.output
    assert "GATE_NOT_EVALUATED" in result.output


def test_missing_policy_is_a_configuration_error(graph_path: Path, tmp_path: Path) -> None:
    """A policy that cannot be loaded is exit 2, never 1 (which means 'gate violated')."""
    result = runner.invoke(
        app, ["gate", str(graph_path), "--policy", str(tmp_path / "absent.yaml")]
    )

    assert result.exit_code == 2, result.output
    assert "GATE_ERROR" in result.output


def test_invalid_policy_reports_readable_field_errors(graph_path: Path, tmp_path: Path) -> None:
    policy = tmp_path / "bad.yaml"
    policy.write_text(
        'version: "1.0"\nrules:\n  - name: bad\n    type: query_max\n    max_rows: "abc"\n',
        encoding="utf-8",
    )

    result = runner.invoke(app, ["gate", str(graph_path), "--policy", str(policy)])

    assert result.exit_code == 2, result.output
    assert "rules.0.max_rows" in result.output
    # The raw pydantic payload must not leak into the message.
    assert "'type':" not in result.output
    assert "errors.pydantic.dev" not in result.output


@pytest.mark.parametrize(
    "body",
    [
        'version: "1.0"\nnote: 2026-02-30\nrules: []\n',
        "rules: " + "[" * 5000 + "]" * 5000 + "\n",
    ],
    ids=["invalid_date", "deep_nesting"],
)
def test_policy_value_yaml_cannot_build_is_a_configuration_error(
    graph_path: Path, tmp_path: Path, body: str
) -> None:
    """PyYAML raises a plain ValueError / RecursionError here; it used to exit 1 ("violated")."""
    policy = tmp_path / "policy.yaml"
    policy.write_text(body, encoding="utf-8")

    result = runner.invoke(app, ["gate", str(graph_path), "--policy", str(policy)])

    assert result.exit_code == 2, result.output
    assert "GATE_ERROR" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


def test_real_gate_violation_still_exits_one(graph_path: Path) -> None:
    """The fail-closed work must not disturb the ordinary violated-policy verdict."""
    result = runner.invoke(app, ["gate", str(graph_path), "--policy", str(POLICY)])

    assert result.exit_code == 1, result.output
    assert "FAIL" in result.stdout


# ------------------------------------------------------------------ malformed graph


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("truncated", '{"nodes": ['),
        ("not_json", "this is not json"),
        ("wrong_shape_list", "[]"),
        ("wrong_shape_string", '"a string"'),
        ("no_graph_keys", "{}"),
        ("nodes_not_a_list", '{"nodes": {"a": 1}}'),
        # Windows PowerShell 5.1 writes UTF-16 when a graph is redirected with `>`.
        ("utf16", '{"nodes": [], "edges": []}'.encode("utf-16")),
        ("node_not_an_object", '{"nodes": [1]}'),
        ("node_without_kind", '{"nodes": [{"id": "x"}]}'),
        ("node_numeric_id", '{"nodes": [{"id": 1, "kind": "application"}]}'),
        ("edge_not_an_object", '{"nodes": [], "edges": [1]}'),
        # The decoder rejects these with RecursionError / ValueError, not JSONDecodeError.
        # (Explicit ids: a 200 KB id overflows PYTEST_CURRENT_TEST on Windows.)
        pytest.param(
            "deep_nesting",
            '{"nodes": ' + "[" * 100_000 + "]" * 100_000 + ', "edges": []}',
            id="deep_nesting",
        ),
        pytest.param(
            "integer_over_4300_digits",
            '{"nodes": [], "edges": [], "x": ' + "1" * 5000 + "}",
            id="integer_over_4300_digits",
        ),
        ("unpaired_surrogate", '{"nodes": [], "edges": [], "x": "\\ud800"}'),
    ],
)
def test_malformed_graph_is_a_parse_error(name: str, content: str | bytes, tmp_path: Path) -> None:
    bad = tmp_path / f"{name}.json"
    if isinstance(content, bytes):
        bad.write_bytes(content)
    else:
        bad.write_text(content, encoding="utf-8")

    result = runner.invoke(app, ["score", str(bad)])

    assert result.exit_code == 2, result.output
    assert "PARSE_ERROR" in result.output
    assert "Traceback" not in result.output


def test_malformed_graph_is_a_parse_error_for_every_graph_command(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("[]", encoding="utf-8")

    for args in (
        ["score", str(bad)],
        ["query", str(bad), "repositories-without-owner"],
        ["explain", str(bad), "app:payments-api"],
        ["gate", str(bad), "--policy", str(POLICY)],
        ["report", str(bad), "--out", str(tmp_path / "r.md")],
        ["badge", str(bad), "--out", str(tmp_path / "b.svg")],
    ):
        result = runner.invoke(app, args)
        assert result.exit_code == 2, f"{args[0]}: {result.output}"
        assert "PARSE_ERROR" in result.output, args[0]


# -------------------------------------------------------------- malformed workspace


@pytest.mark.parametrize(
    ("relative", "content"),
    [
        ("findings/code.sarif", '{"runs": ["x"]}'),
        ("findings/code.sarif", b'{"runs": []}\xff'),
        ("sbom/app.cyclonedx.json", "[]"),
        (
            "catalog/applications.yaml",
            "applications:\n  - id: app:a\n    name: A\n"
            "    observed_at: '2026-01-01T00:00:00Z'\n    labels: [x, y]\n",
        ),
        (
            "controls/controls.yaml",
            "controls:\n  - id: c\n    name: C\n    observed_at: '2026-01-01T00:00:00Z'\n"
            '    control_family: sast\n    enforced: "false"\n',
        ),
        (
            "catalog/owners.yaml",
            "base: &owner {id: o, name: O, team: t, observed_at: '2026-01-01T00:00:00Z'}\n"
            "owners: [*owner]\n",
        ),
        # An unpaired surrogate escape in free text: `validate` passed and `ingest`
        # crashed writing graph.json.
        (
            "findings/code.sarif",
            '{"runs": [{"tool": {"driver": {"name": "t", "rules": [{"id": "r", '
            '"shortDescription": {"text": "Rule"}}]}}, '
            '"results": [{"ruleId": "r", "message": {"text": "\\ud800"}}]}]}',
        ),
        (
            "catalog/applications.yaml",
            "applications:\n  - id: app:a\n    name: A\n"
            "    observed_at: '2026-01-01T00:00:00Z'\n    description: \"\\ud800\"\n",
        ),
    ],
)
@pytest.mark.parametrize("command", ["validate", "ingest"])
def test_malformed_workspace_file_is_a_parse_error(
    command: str, relative: str, content: str | bytes, tmp_path: Path
) -> None:
    workspace = tmp_path / "ws"
    target = workspace / relative
    target.parent.mkdir(parents=True)
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content, encoding="utf-8")
    args = [command, str(workspace)]
    if command == "ingest":
        args += ["--out", str(tmp_path / "graph.json")]

    result = runner.invoke(app, args)

    assert result.exit_code == 2, result.output
    assert "PARSE_ERROR" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


@pytest.mark.parametrize("value", ["[/x]", "[bold]oops"])
@pytest.mark.parametrize("command", ["validate", "ingest"])
def test_error_message_is_printed_literally_not_as_markup(
    command: str, value: str, tmp_path: Path
) -> None:
    """Rich parsed the echoed value as markup: `[/x]` crashed the CLI with MarkupError
    (traceback, exit 1) and `[bold]` vanished, hiding the value that was wrong."""
    target = tmp_path / "ws" / "catalog" / "applications.yaml"
    target.parent.mkdir(parents=True)
    target.write_text(
        "applications:\n  - id: app:a\n    name: A\n    observed_at: '2026-01-01T00:00:00Z'\n"
        f'    criticality: "{value}"\n',
        encoding="utf-8",
    )
    args = [command, str(tmp_path / "ws")]
    if command == "ingest":
        args += ["--out", str(tmp_path / "graph.json")]

    result = runner.invoke(app, args)

    assert result.exit_code == 2, result.output
    assert "PARSE_ERROR" in result.output
    assert f"'{value}'" in result.output


def test_validation_issues_are_printed_literally_not_as_markup(tmp_path: Path) -> None:
    """An unresolved `owner_id: "[/x]"` is a warning; rendering it crashed `validate`."""
    workspace = tmp_path / "ws"
    shutil.copytree(DEMO, workspace)
    repositories = workspace / "catalog" / "repositories.yaml"
    text = repositories.read_text(encoding="utf-8")
    edited = text.replace("owner_id: owner:payments-team", 'owner_id: "[/x]"', 1)
    assert edited != text
    repositories.write_text(edited, encoding="utf-8")

    result = runner.invoke(app, ["validate", str(workspace)])

    assert result.exit_code == 0, result.output
    assert result.exception is None


def test_epss_feed_with_an_oversized_csv_field_is_a_parse_error(tmp_path: Path) -> None:
    """csv.Error is not a ValueError: it escaped as a traceback with exit 1."""
    feed = tmp_path / "epss.csv"
    feed.write_text(
        "cve,epss,percentile\nCVE-2020-11023," + "0" * 200_000 + ",0.5\n", encoding="utf-8"
    )

    result = runner.invoke(
        app, ["ingest", str(DEMO), "--epss-feed", str(feed), "--out", str(tmp_path / "g.json")]
    )

    assert result.exit_code == 2, result.output
    assert "PARSE_ERROR" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


# ----------------------------------------------------------------- output guards


def test_out_refuses_to_overwrite_the_input_graph(graph_path: Path, tmp_path: Path) -> None:
    victim = tmp_path / "graph.json"
    victim.write_text(graph_path.read_text(encoding="utf-8"), encoding="utf-8")
    before = victim.read_bytes()

    result = runner.invoke(
        app,
        [
            "query",
            str(victim),
            "repositories-without-owner",
            "--format",
            "json",
            "--out",
            str(victim),
        ],
    )

    assert result.exit_code == 2, result.output
    assert "INVALID_OUTPUT_PATH" in result.output
    assert victim.read_bytes() == before, "the input graph was modified"


def test_diff_out_refuses_to_overwrite_either_input(graph_path: Path, tmp_path: Path) -> None:
    head = tmp_path / "head.json"
    head.write_text(graph_path.read_text(encoding="utf-8"), encoding="utf-8")
    before = head.read_bytes()

    result = runner.invoke(
        app, ["diff", str(graph_path), str(head), "--format", "json", "--out", str(head)]
    )

    assert result.exit_code == 2, result.output
    assert head.read_bytes() == before


def test_out_onto_a_directory_is_an_actionable_error(graph_path: Path, tmp_path: Path) -> None:
    target = tmp_path / "a-directory"
    target.mkdir()

    result = runner.invoke(
        app, ["score", str(graph_path), "--format", "json", "--out", str(target)]
    )

    assert result.exit_code == 2, result.output
    assert "must be a file path, not a directory" in result.output
    assert "Permission denied" not in result.output


def test_unknown_entity_is_a_lookup_error_not_a_violation(graph_path: Path) -> None:
    """`explain` on a bad id must not share the exit code that means 'gate violated'."""
    result = runner.invoke(app, ["explain", str(graph_path), "app:no-such-thing"])

    assert result.exit_code == 2, result.output
    assert "ENTITY_NOT_FOUND" in result.output


def test_valid_graph_still_loads(graph_path: Path) -> None:
    """Guard against the shape check rejecting legitimate graphs."""
    result = runner.invoke(app, ["score", str(graph_path), "--format", "json"])

    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["scores"]


# ------------------------------------------------------- flags that did nothing quietly


@pytest.mark.parametrize(
    "args",
    [
        ["score", "--format", "table"],
        ["score", "--by", "owner", "--format", "table"],
        ["query", "repositories-without-owner", "--format", "table"],
    ],
)
def test_out_with_table_format_is_rejected(
    args: list[str], graph_path: Path, tmp_path: Path
) -> None:
    """`--format table` has no payload, so `--out` used to be accepted and then ignored."""
    target = tmp_path / "never-written.md"
    argv = [args[0], str(graph_path), *args[1:], "--out", str(target)]

    result = runner.invoke(app, argv)

    assert result.exit_code == 2, result.output
    assert not target.exists(), "a file was written for a format that has no payload"


@pytest.mark.parametrize("value", ["regression", "bogus", ""])
def test_invalid_fail_on_is_a_usage_error_not_a_regression(value: str, graph_path: Path) -> None:
    """exit 1 from `diff` means 'regression detected'; a flag typo must not claim one."""
    result = runner.invoke(app, ["diff", str(graph_path), str(graph_path), "--fail-on", value])

    assert result.exit_code == 2, result.output


@pytest.mark.parametrize("value", ["DEBGU", "BASIC_FORMAT", "verbose", ""])
def test_invalid_log_level_is_rejected(value: str, graph_path: Path) -> None:
    """Unvalidated values used to silently fall back to INFO, or crash on `BASIC_FORMAT`."""
    result = runner.invoke(app, ["--log-level", value, "score", str(graph_path)])

    assert result.exit_code == 2, result.output
    assert "Traceback" not in result.output


def test_valid_log_levels_are_accepted(graph_path: Path) -> None:
    for value in ("debug", "INFO", "Warning", "ERROR", "critical"):
        result = runner.invoke(app, ["--log-level", value, "score", str(graph_path)])
        assert result.exit_code == 0, f"{value}: {result.output}"


def test_report_help_lists_every_supported_format() -> None:
    """`--help` is the doc most users read; it advertised markdown only."""
    result = runner.invoke(app, ["report", "--help"])

    assert result.exit_code == 0
    assert "html" in result.output
    assert "markdown" in result.output


def test_grouped_scores_expose_a_joinable_key(graph_path: Path) -> None:
    """`group` is a display name; consumers need the id to join back on."""
    result = runner.invoke(app, ["score", str(graph_path), "--by", "owner", "--format", "json"])

    assert result.exit_code == 0, result.output
    groups = json.loads(result.stdout)["groups"]
    assert groups
    for group in groups:
        assert group["group_key"], "grouped output carries no stable key"
