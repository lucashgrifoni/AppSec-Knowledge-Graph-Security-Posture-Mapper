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
  and printed "wrote ...". The first guard covered the payload writes only: `report`,
  `badge`, `export`, `gate --sarif-out` and `ingest` still wrote over their inputs or
  crashed on a directory, and a write that failed exited 1 ("violated", "regression").
"""

from __future__ import annotations

import errno
import json
import os
import shutil
import stat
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


# Every command that writes a file, as (argv, file that must survive) built from the input
# graph `g`, the gate policy `p` and a scratch directory `t` holding a copy of the demo
# workspace (`t / "ws"`) and an EPSS feed (`t / "epss.csv"`).
_OVERWRITE_CASES = {
    "query_out_graph": lambda g, p, t: (
        ["query", str(g), "repositories-without-owner", "--format", "json", "--out", str(g)],
        g,
    ),
    "score_out_graph": lambda g, p, t: (["score", str(g), "--format", "json", "--out", str(g)], g),
    "explain_out_graph": lambda g, p, t: (
        ["explain", str(g), "app:payments-api", "--format", "json", "--out", str(g)],
        g,
    ),
    "gate_out_graph": lambda g, p, t: (
        ["gate", str(g), "--policy", str(p), "--format", "json", "--out", str(g)],
        g,
    ),
    "gate_out_policy": lambda g, p, t: (
        ["gate", str(g), "--policy", str(p), "--format", "json", "--out", str(p)],
        p,
    ),
    "gate_sarif_out_graph": lambda g, p, t: (
        ["gate", str(g), "--policy", str(p), "--sarif-out", str(g)],
        g,
    ),
    "gate_sarif_out_policy": lambda g, p, t: (
        ["gate", str(g), "--policy", str(p), "--sarif-out", str(p)],
        p,
    ),
    "report_markdown_out_graph": lambda g, p, t: (["report", str(g), "--out", str(g)], g),
    "report_html_out_graph": lambda g, p, t: (
        ["report", str(g), "--format", "html", "--out", str(g)],
        g,
    ),
    "badge_out_graph": lambda g, p, t: (["badge", str(g), "--out", str(g)], g),
    "export_json_out_graph": lambda g, p, t: (
        ["export", str(g), "--format", "json", "--out", str(g)],
        g,
    ),
    "export_csv_out_graph": lambda g, p, t: (
        ["export", str(g), "--format", "csv", "--out", str(g)],
        g,
    ),
    "ingest_out_workspace_file": lambda g, p, t: (
        ["ingest", str(t / "ws"), "--out", str(t / "ws" / "catalog" / "applications.yaml")],
        t / "ws" / "catalog" / "applications.yaml",
    ),
    "ingest_out_findings_file": lambda g, p, t: (
        ["ingest", str(t / "ws"), "--out", str(t / "ws" / "findings" / "code-scanning.sarif")],
        t / "ws" / "findings" / "code-scanning.sarif",
    ),
    "ingest_out_feed": lambda g, p, t: (
        ["ingest", str(t / "ws"), "--epss-feed", str(t / "epss.csv"), "--out", str(t / "epss.csv")],
        t / "epss.csv",
    ),
}


@pytest.fixture
def scratch(graph_path: Path, tmp_path: Path) -> tuple[Path, Path, Path]:
    """A private copy of the graph, the policy and the demo workspace, plus an EPSS feed."""
    graph = tmp_path / "graph.json"
    graph.write_bytes(graph_path.read_bytes())
    policy = tmp_path / "gate.yaml"
    policy.write_bytes(POLICY.read_bytes())
    shutil.copytree(DEMO, tmp_path / "ws")
    epss = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "epss_demo.csv"
    (tmp_path / "epss.csv").write_bytes(epss.read_bytes())
    return graph, policy, tmp_path


@pytest.mark.parametrize("case", sorted(_OVERWRITE_CASES))
def test_no_write_overwrites_a_file_the_command_reads(
    case: str, scratch: tuple[Path, Path, Path]
) -> None:
    """Only the payload writes were guarded: `report` and `badge` overwrote the graph with
    exit 0, `gate --sarif-out` overwrote it before exiting 1, and `export --format csv`
    onto the graph crashed with a FileExistsError traceback."""
    argv, victim = _OVERWRITE_CASES[case](*scratch)
    before = victim.read_bytes()

    result = runner.invoke(app, argv)

    assert result.exit_code == 2, result.output
    assert "INVALID_OUTPUT_PATH" in result.output
    assert victim.read_bytes() == before, f"{victim.name} was modified"
    assert result.exception is None or isinstance(result.exception, SystemExit)


_DIRECTORY_CASES = {
    "query": lambda g, p, d: [
        "query",
        str(g),
        "repositories-without-owner",
        "--format",
        "json",
        "--out",
        str(d),
    ],
    "explain": lambda g, p, d: ["explain", str(g), "app:payments-api", "--out", str(d)],
    "diff": lambda g, p, d: ["diff", str(g), str(g), "--format", "json", "--out", str(d)],
    "gate_out": lambda g, p, d: ["gate", str(g), "--policy", str(p), "--out", str(d)],
    "gate_sarif_out": lambda g, p, d: ["gate", str(g), "--policy", str(p), "--sarif-out", str(d)],
    "report": lambda g, p, d: ["report", str(g), "--out", str(d)],
    "badge": lambda g, p, d: ["badge", str(g), "--out", str(d)],
    "export_json": lambda g, p, d: ["export", str(g), "--format", "json", "--out", str(d)],
    "ingest": lambda g, p, d: ["ingest", str(DEMO), "--out", str(d)],
}


@pytest.mark.parametrize("case", sorted(_DIRECTORY_CASES))
def test_every_file_write_onto_a_directory_is_an_actionable_error(
    case: str, graph_path: Path, tmp_path: Path
) -> None:
    """Outside the payload writes a directory target raised PermissionError: traceback, exit 1."""
    target = tmp_path / "a-directory"
    target.mkdir()

    result = runner.invoke(app, _DIRECTORY_CASES[case](graph_path, POLICY, target))

    assert result.exit_code == 2, result.output
    assert "INVALID_OUTPUT_PATH" in result.output
    assert "must be a file path, not a directory" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert list(target.iterdir()) == []


def test_gate_out_and_sarif_out_on_one_file_is_refused(graph_path: Path, tmp_path: Path) -> None:
    """The SARIF file used to overwrite the payload written a moment before, in silence."""
    target = tmp_path / "gate.out"

    result = runner.invoke(
        app,
        [
            "gate",
            str(graph_path),
            "--policy",
            str(POLICY),
            "--format",
            "json",
            "--out",
            str(target),
            "--sarif-out",
            str(tmp_path / "." / "gate.out"),
        ],
    )

    assert result.exit_code == 2, result.output
    assert "INVALID_OUTPUT_PATH" in result.output
    assert not target.exists(), "an output was written before the clash was reported"


def test_gate_checks_sarif_out_before_writing_out(graph_path: Path, tmp_path: Path) -> None:
    """A bad --sarif-out must not leave a fresh --out behind next to the error."""
    payload = tmp_path / "gate.json"
    directory = tmp_path / "a-directory"
    directory.mkdir()

    result = runner.invoke(
        app,
        [
            "gate",
            str(graph_path),
            "--policy",
            str(POLICY),
            "--format",
            "json",
            "--out",
            str(payload),
            "--sarif-out",
            str(directory),
        ],
    )

    assert result.exit_code == 2, result.output
    assert not payload.exists()


_UNWRITABLE_CASES = {
    "score": lambda g, p, o: ["score", str(g), "--format", "json", "--out", str(o)],
    # exit 1 from diff means "regression detected"; a write failure must not say that.
    "diff": lambda g, p, o: ["diff", str(g), str(g), "--format", "json", "--out", str(o)],
    "gate_out": lambda g, p, o: ["gate", str(g), "--policy", str(p), "--out", str(o)],
    "gate_sarif_out": lambda g, p, o: ["gate", str(g), "--policy", str(p), "--sarif-out", str(o)],
    "gate_out_and_sarif_out": lambda g, p, o: [
        "gate",
        str(g),
        "--policy",
        str(p),
        "--out",
        str(o),
        "--sarif-out",
        str(o.with_suffix(".sarif")),
    ],
    "report": lambda g, p, o: ["report", str(g), "--out", str(o)],
    "badge": lambda g, p, o: ["badge", str(g), "--out", str(o)],
    "export_json": lambda g, p, o: ["export", str(g), "--format", "json", "--out", str(o)],
    "export_csv": lambda g, p, o: ["export", str(g), "--format", "csv", "--out", str(o)],
    "ingest": lambda g, p, o: ["ingest", str(DEMO), "--out", str(o)],
}


@pytest.mark.parametrize("case", sorted(_UNWRITABLE_CASES))
def test_a_file_that_cannot_be_written_is_exit_two(
    case: str, graph_path: Path, tmp_path: Path
) -> None:
    """`--out` under a regular file: the parent `mkdir` ran outside the error handling, so
    it ended in a FileExistsError traceback, and a caught write error was exit 1."""
    blocker = tmp_path / "a-file"
    blocker.write_text("not a directory", encoding="utf-8")
    # `gate --sarif-out` only runs after a verdict; the demo policy is violated (exit 1).
    result = runner.invoke(app, _UNWRITABLE_CASES[case](graph_path, POLICY, blocker / "out"))

    assert result.exit_code == 2, result.output
    assert "EXPORT_ERROR" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


@pytest.mark.parametrize("case", sorted(_UNWRITABLE_CASES))
def test_a_target_that_cannot_be_stat_ed_is_exit_two(
    case: str, graph_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Python 3.12's `Path.is_dir()` / `exists()` re-raise EACCES (3.13 returns False), and
    the output checks called them outside the error handling. `--out /root/x.json` run as
    a non-root user on Linux therefore ended in a PermissionError traceback with exit 1,
    which `diff` and `gate` use for "regression" / "violated". Here stat() of anything under
    `blocker` fails with EACCES, as it does under a directory without search permission,
    and the write itself fails as well."""
    blocker = tmp_path.resolve() / "a-file"
    blocker.write_text("not a directory", encoding="utf-8")
    locked = str(blocker) + os.sep
    real_stat = os.stat

    def stat_denied_under_blocker(path: object, *args: object, **kwargs: object) -> object:
        if isinstance(path, (str, os.PathLike)) and os.fspath(path).startswith(locked):
            raise PermissionError(errno.EACCES, "Permission denied", os.fspath(path))
        return real_stat(path, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat_denied_under_blocker)

    result = runner.invoke(app, _UNWRITABLE_CASES[case](graph_path, POLICY, blocker / "out"))

    assert result.exit_code == 2, result.output
    assert "EXPORT_ERROR" in result.output
    assert result.exception is None or isinstance(result.exception, SystemExit)


def test_a_read_only_out_file_is_exit_two_not_a_regression(
    graph_path: Path, tmp_path: Path
) -> None:
    target = tmp_path / "diff.json"
    target.write_text("{}", encoding="utf-8")
    target.chmod(stat.S_IREAD)
    try:
        if os.access(target, os.W_OK):  # pragma: no cover - e.g. running as root
            pytest.skip("the file stays writable for this user")
        result = runner.invoke(
            app,
            ["diff", str(graph_path), str(graph_path), "--format", "json", "--out", str(target)],
        )
    finally:
        target.chmod(stat.S_IREAD | stat.S_IWRITE)

    assert result.exit_code == 2, result.output
    assert "EXPORT_ERROR" in result.output


@pytest.mark.parametrize("command", ["report", "badge", "export_json", "gate_sarif_out"])
def test_out_through_a_hard_link_to_the_graph_is_refused(
    command: str, scratch: tuple[Path, Path, Path]
) -> None:
    """`resolve()` sees two names for one file as two files; `samefile()` does not."""
    graph, policy, tmp = scratch
    link = tmp / "link.json"
    try:
        os.link(graph, link)
    except OSError as exc:  # pragma: no cover - file system without hard links
        pytest.skip(f"no hard links here: {exc}")
    before = graph.read_bytes()
    argv = {
        "report": ["report", str(graph), "--out", str(link)],
        "badge": ["badge", str(graph), "--out", str(link)],
        "export_json": ["export", str(graph), "--format", "json", "--out", str(link)],
        "gate_sarif_out": ["gate", str(graph), "--policy", str(policy), "--sarif-out", str(link)],
    }[command]

    result = runner.invoke(app, argv)

    assert result.exit_code == 2, result.output
    assert "INVALID_OUTPUT_PATH" in result.output
    assert graph.read_bytes() == before


def test_out_in_another_letter_case_is_refused_where_names_ignore_case(
    scratch: tuple[Path, Path, Path],
) -> None:
    graph, _, tmp = scratch
    other_case = tmp / "GRAPH.JSON"
    if not other_case.exists():
        pytest.skip("this file system tells GRAPH.JSON from graph.json")
    before = graph.read_bytes()

    result = runner.invoke(app, ["report", str(graph), "--out", str(other_case)])

    assert result.exit_code == 2, result.output
    assert graph.read_bytes() == before


# --------------------------------------------------------- output defaults and bytes


def test_report_html_without_out_is_written_as_html(
    graph_path: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The default target was `reports/security-posture-report.md` for either format."""
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["report", str(graph_path), "--format", "html"])

    assert result.exit_code == 0, result.output
    written = tmp_path / "reports" / "security-posture-report.html"
    assert written.read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert not (tmp_path / "reports" / "security-posture-report.md").exists()


def test_report_markdown_without_out_keeps_its_default(
    graph_path: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["report", str(graph_path)])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "reports" / "security-posture-report.md").is_file()
    assert not (tmp_path / "reports" / "security-posture-report.html").exists()


def test_export_json_without_out_is_not_a_file_named_csv(
    graph_path: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """The default target was `reports/csv`, the CSV directory's name, for JSON too."""
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["export", str(graph_path), "--format", "json"])

    assert result.exit_code == 0, result.output
    assert not (tmp_path / "reports" / "csv").exists()
    written = tmp_path / "reports" / "graph.json"
    assert json.loads(written.read_text(encoding="utf-8")) == json.loads(
        graph_path.read_text(encoding="utf-8")
    )


def test_export_csv_without_out_keeps_its_default(
    graph_path: Path, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.chdir(tmp_path)

    result = runner.invoke(app, ["export", str(graph_path)])

    assert result.exit_code == 0, result.output
    assert (tmp_path / "reports" / "csv" / "scores.csv").is_file()


@pytest.mark.parametrize(
    ("case", "name"),
    [
        ("export_json", "g.json"),
        ("report_markdown", "r.md"),
        ("report_html", "r.html"),
        ("badge", "b.svg"),
        ("gate_sarif", "g.sarif"),
    ],
)
def test_written_files_have_the_same_bytes_on_every_platform(
    case: str, name: str, graph_path: Path, tmp_path: Path
) -> None:
    """These writes used text mode, so Windows turned every newline into CRLF."""
    target = tmp_path / name
    argv = {
        "export_json": ["export", str(graph_path), "--format", "json", "--out", str(target)],
        "report_markdown": ["report", str(graph_path), "--out", str(target)],
        "report_html": ["report", str(graph_path), "--format", "html", "--out", str(target)],
        "badge": ["badge", str(graph_path), "--out", str(target)],
        "gate_sarif": [
            "gate",
            str(graph_path),
            "--policy",
            str(POLICY),
            "--sarif-out",
            str(target),
        ],
    }[case]

    result = runner.invoke(app, argv)

    assert target.is_file(), result.output
    raw = target.read_bytes()
    assert b"\r\n" not in raw
    assert b"\n" in raw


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
