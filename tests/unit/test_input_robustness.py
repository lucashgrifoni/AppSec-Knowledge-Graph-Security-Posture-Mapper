"""Malformed, hostile or loosely typed input ends in a ParseError, never in a traceback.

Three defect classes are pinned here:

* **Parsers crashed on wrong shapes.** A SARIF root that is a list, a run that is a
  string, a CycloneDX root that is a list, catalog ``labels`` given as a list, a numeric
  ``id``, bytes that are not UTF-8: each raised a raw ``AttributeError`` /
  ``ValueError`` / pydantic ``ValidationError`` / ``UnicodeDecodeError`` that the CLI does
  not catch, so it printed a traceback and exited 1, the code CI reads as "violation".
* **YAML aliases and unbounded input.** 526 bytes of nested aliases expanded into an
  error message of 226 MB and minutes of CPU; nothing bounded the size of a file read.
* **Silent boolean coercion.** ``bool("false")`` is ``True``, so ``enforced: "false"``
  switched a control on and ``has_sbom: "false"`` removed the missing-SBOM penalty.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from appsec_kg.application.gate_service import load_policy
from appsec_kg.application.graph_service import GraphService
from appsec_kg.errors import GateError, ParseError
from appsec_kg.infrastructure.parsers import _common
from appsec_kg.infrastructure.parsers.catalog_parser import parse_applications
from appsec_kg.infrastructure.parsers.controls_parser import parse_controls
from appsec_kg.infrastructure.parsers.cyclonedx_parser import parse_cyclonedx
from appsec_kg.infrastructure.parsers.epss_parser import load_epss_feed
from appsec_kg.infrastructure.parsers.kev_parser import load_kev_feed
from appsec_kg.infrastructure.parsers.pipeline_parser import parse_pipelines
from appsec_kg.infrastructure.parsers.sarif_parser import parse_sarif
from appsec_kg.infrastructure.parsers.scanner_sources_parser import parse_scanner_sources


def _json_decodes_deep_nesting() -> bool:
    """True where the json decoder handles 100 000 nested arrays without RecursionError.

    CPython up to 3.13 raises RecursionError, which used to escape as a traceback. 3.14
    decodes it, so the same document is simply valid JSON there.
    """
    try:
        json.loads("[" * 100_000 + "]" * 100_000)
    except RecursionError:
        return False
    return True


DEEP_JSON_DECODES = _json_decodes_deep_nesting()

NOW = datetime(2026, 4, 24, tzinfo=UTC)
KW: dict[str, Any] = {"ingested_at": NOW, "source_path": "x"}

APPLICATION = (
    "applications:\n  - id: {id}\n    name: App\n    observed_at: '2026-04-01T00:00:00Z'\n{extra}"
)
CONTROL = (
    "controls:\n"
    "  - id: ctrl:a\n"
    "    name: Control A\n"
    "    observed_at: '2026-04-01T00:00:00Z'\n"
    "    control_family: sast\n"
    "{extra}"
)
PIPELINE = (
    "pipelines:\n"
    "  - id: pipe:a\n"
    "    name: Pipeline A\n"
    "    observed_at: '2026-04-01T00:00:00Z'\n"
    "    repository_id: repo:a\n"
    "    platform: github-actions\n"
    "{extra}"
)


def _write(path: Path, body: str | bytes) -> Path:
    if isinstance(body, bytes):
        path.write_bytes(body)
    else:
        path.write_text(body, encoding="utf-8")
    return path


def _parse(parser: Callable[..., Any]) -> Callable[[Path], Any]:
    return lambda path: parser(path, **KW)


# --------------------------------------------------------------- wrong shapes (H-05)


@pytest.mark.parametrize(
    ("name", "parse", "file_name", "body", "where"),
    [
        ("sarif_root_list", _parse(parse_sarif), "a.sarif", "[1, 2]", "SARIF root"),
        ("sarif_run_string", _parse(parse_sarif), "a.sarif", '{"runs": ["x"]}', "runs[0]"),
        (
            "sarif_physical_location_string",
            _parse(parse_sarif),
            "a.sarif",
            '{"runs": [{"results": [{"locations": [{"physicalLocation": "src/a.py"}]}]}]}',
            "runs[0].results[0].locations[0].physicalLocation",
        ),
        ("sarif_invalid_utf8", _parse(parse_sarif), "a.sarif", b'{"runs": []}\xff', "UTF-8"),
        ("cyclonedx_root_list", _parse(parse_cyclonedx), "a.cyclonedx.json", "[]", "root"),
        (
            "catalog_labels_list",
            _parse(parse_applications),
            "applications.yaml",
            APPLICATION.format(id="app:a", extra="    labels: [x, y]\n"),
            "applications[0]",
        ),
        (
            "catalog_numeric_id",
            _parse(parse_applications),
            "applications.yaml",
            APPLICATION.format(id="123", extra=""),
            "applications[0]",
        ),
        (
            "yaml_invalid_utf8",
            _parse(parse_applications),
            "applications.yaml",
            b"applications: []\n# \xff\n",
            "UTF-8",
        ),
        ("kev_invalid_utf8", load_kev_feed, "kev.json", b"\xff\xfe{}", "UTF-8"),
    ],
)
def test_malformed_input_is_a_parse_error(
    tmp_path: Path,
    name: str,
    parse: Callable[[Path], Any],
    file_name: str,
    body: str | bytes,
    where: str,
) -> None:
    path = _write(tmp_path / file_name, body)

    with pytest.raises(ParseError) as info:
        parse(path)

    message = str(info.value)
    assert str(path) in message, name
    assert where in message, name


def test_numeric_id_error_names_the_field(tmp_path: Path) -> None:
    path = _write(tmp_path / "applications.yaml", APPLICATION.format(id="123", extra=""))

    with pytest.raises(ParseError, match=r"applications\[0\].*\bid\b"):
        parse_applications(path, **KW)


def test_missing_required_field_message_is_unchanged(tmp_path: Path) -> None:
    path = _write(tmp_path / "applications.yaml", "applications:\n  - id: app:a\n")

    with pytest.raises(ParseError, match=r"applications\[0\] missing required field 'name'"):
        parse_applications(path, **KW)


@pytest.mark.parametrize(
    ("name", "body", "where"),
    [
        ("utf16", '{"nodes": [], "edges": []}'.encode("utf-16"), "UTF-8"),
        ("node_not_an_object", '{"nodes": [1]}', "nodes[0]"),
        ("node_without_kind", '{"nodes": [{"id": "x"}]}', "nodes[0]"),
        ("node_unknown_kind", '{"nodes": [{"id": "x", "kind": "bogus"}]}', "nodes[0]"),
        ("edge_not_an_object", '{"nodes": [], "edges": [1]}', "edges[0]"),
        # Rejected by the JSON decoder itself, but as RecursionError / ValueError, which
        # escaped the JSONDecodeError handler: traceback, exit 1.
        # (Explicit ids: a 200 KB id overflows PYTEST_CURRENT_TEST on Windows.)
        pytest.param(
            "deep_nesting",
            '{"nodes": ' + "[" * 100_000 + "]" * 100_000 + ', "edges": []}',
            # Python 3.14 decodes the nesting, so the shape check refuses it instead.
            "nodes[0]" if DEEP_JSON_DECODES else "not valid JSON",
            id="deep_nesting",
        ),
        pytest.param(
            "integer_over_4300_digits",
            '{"nodes": [], "edges": [], "x": ' + "1" * 5000 + "}",
            "not valid JSON",
            id="integer_over_4300_digits",
        ),
    ],
)
def test_malformed_graph_names_file_and_entry(
    tmp_path: Path, name: str, body: str | bytes, where: str
) -> None:
    path = _write(tmp_path / f"{name}.json", body)

    with pytest.raises(ParseError) as info:
        GraphService().load(path)

    assert str(path) in str(info.value)
    assert where in str(info.value)


# ---------------------------------------------------------- aliases and size (H-06)


def _alias_bomb(depth: int) -> str:
    lines = ['a0: &a0 ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]']
    for level in range(1, depth + 1):
        lines.append(f"a{level}: &a{level} [" + ", ".join([f"*a{level - 1}"] * 9) + "]")
    return "\n".join(lines) + "\n"


def test_yaml_alias_bomb_is_refused(tmp_path: Path) -> None:
    # Before the fix, depth 4 echoed ~0.5 MB; the original 526-byte report reached 226 MB.
    body = _alias_bomb(4) + APPLICATION.format(id="app:a", extra="    environments: *a4\n")
    path = _write(tmp_path / "applications.yaml", body)

    with pytest.raises(ParseError, match="alias") as info:
        parse_applications(path, **KW)

    assert len(str(info.value)) < 1_000


def test_gate_policy_alias_is_refused(tmp_path: Path) -> None:
    policy = _write(tmp_path / "policy.yaml", _alias_bomb(3) + 'version: "1.0"\nrules: *a3\n')

    # Before: a GateError whose message echoed the expanded aliases (~200 KB at depth 3).
    with pytest.raises(GateError, match="found alias") as info:
        load_policy(policy)

    assert len(str(info.value)) < 1_000


def test_gate_policy_that_is_not_utf8_is_a_gate_error(tmp_path: Path) -> None:
    policy = _write(tmp_path / "policy.yaml", b"rules: []\n# \xff\n")

    with pytest.raises(GateError, match="UTF-8"):
        load_policy(policy)


@pytest.mark.parametrize(
    "body",
    [
        'version: "1.0"\nnote: 2026-02-30\nrules: []\n',  # ValueError: day is out of range
        "version: !!int abc\nrules: []\n",  # ValueError from int()
        "version: !!bool abc\nrules: []\n",  # KeyError
        "note: !!timestamp abc\nrules: []\n",  # AttributeError
        "version: " + "1" * 5000 + "\nrules: []\n",  # ValueError: over 4300 digits
        "rules: " + "[" * 5000 + "]" * 5000 + "\n",  # RecursionError
    ],
    ids=["invalid_date", "bad_int_tag", "bad_bool_tag", "bad_timestamp_tag", "huge_int", "deep"],
)
def test_gate_policy_value_pyyaml_cannot_build_is_a_gate_error(tmp_path: Path, body: str) -> None:
    # Only ParseError and yaml.YAMLError were caught: these escaped with a traceback and
    # exit 1, which for `gate` means "policy violated".
    policy = _write(tmp_path / "policy.yaml", body)

    with pytest.raises(GateError) as info:
        load_policy(policy)

    assert info.value.code == "GATE_ERROR"
    assert str(policy) in str(info.value)
    assert len(str(info.value)) < 1_000


@pytest.mark.parametrize(
    ("parse", "file_name", "body", "match"),
    [
        (
            _parse(parse_applications),
            "applications.yaml",
            APPLICATION.format(id="app:a", extra=f"    criticality: {'x' * 200_000}\n"),
            "criticality",
        ),
        # The header list and the file name were echoed whole.
        (load_epss_feed, "epss.csv", "a," * 200_000 + "b\n", "header must include"),
        (
            parse_scanner_sources,
            "sources.yaml",
            f"sources:\n  - file: {'x' * 200_000}\n",
            "must declare application_id or repository_id",
        ),
    ],
    ids=["catalog_value", "epss_header", "sources_file_name"],
)
def test_error_message_does_not_echo_a_huge_value(
    tmp_path: Path, parse: Callable[[Path], Any], file_name: str, body: str, match: str
) -> None:
    path = _write(tmp_path / file_name, body)

    with pytest.raises(ParseError, match=match) as info:
        parse(path)

    assert len(str(info.value)) < 1_000


@pytest.mark.parametrize(
    ("body", "line"),
    [
        ("cve,epss,percentile\nCVE-2020-11023," + "0" * 200_000 + ",0.5\n", "line 2"),
        ("cve,epss,percentile," + "h" * 200_000 + "\nCVE-2020-11023,0.1,0.5,x\n", "line 1"),
        (
            "#model_version:v1,score_date:2026-05-15T00:00:00+0000\n"
            "cve,epss,percentile\nCVE-2020-11023," + "0" * 200_000 + ",0.5\n",
            "line 3",
        ),
    ],
    ids=["row", "header", "row_after_comment"],
)
def test_epss_csv_field_over_the_csv_limit_is_a_parse_error(
    tmp_path: Path, body: str, line: str
) -> None:
    # The csv module raises csv.Error, which is not a ValueError: it escaped the
    # conversion to ParseError and `ingest --epss-feed` ended in a traceback, exit 1.
    path = _write(tmp_path / "epss.csv", body)

    with pytest.raises(ParseError, match="field larger than field limit") as info:
        load_epss_feed(path)

    assert str(path) in str(info.value)
    assert line in str(info.value)


def test_input_size_limit_is_64_mib() -> None:
    assert _common.MAX_INPUT_BYTES == 64 * 1024 * 1024


@pytest.mark.parametrize(
    ("file_name", "body", "parse"),
    [
        ("applications.yaml", APPLICATION.format(id="app:a", extra=""), _parse(parse_applications)),
        ("a.sarif", '{"runs": []}' + " " * 200, _parse(parse_sarif)),
        ("graph.json", '{"nodes": [], "edges": []}' + " " * 200, GraphService().load),
    ],
)
def test_file_over_the_size_limit_is_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    file_name: str,
    body: str,
    parse: Callable[[Path], Any],
) -> None:
    monkeypatch.setattr(_common, "MAX_INPUT_BYTES", 64)
    path = _write(tmp_path / file_name, body)

    with pytest.raises(ParseError, match="size limit"):
        parse(path)


# ----------------------------------------------------- unpaired surrogates (H-05)

# A SARIF finding whose name comes from its rule, so the message text lands only in the
# free-text `description`, which pydantic does not check for valid Unicode.
SARIF_MESSAGE = (
    '{{"runs": [{{"tool": {{"driver": {{"name": "t", "rules": [{{"id": "r", '
    '"shortDescription": {{"text": "Rule"}}}}]}}}}, '
    '"results": [{{"ruleId": "r", "message": {{"text": "{text}"}}}}]}}]}}'
)


@pytest.mark.parametrize(
    ("parse", "file_name", "body"),
    [
        pytest.param(
            _parse(parse_sarif), "a.sarif", SARIF_MESSAGE.format(text="\\ud800"), id="sarif_text"
        ),
        pytest.param(_parse(parse_sarif), "a.sarif", '{"runs": [], "\\udc00": 1}', id="json_key"),
        pytest.param(
            _parse(parse_applications),
            "applications.yaml",
            APPLICATION.format(id="app:a", extra='    description: "\\ud800"\n'),
            id="yaml_short_escape",
        ),
        pytest.param(
            _parse(parse_applications),
            "applications.yaml",
            APPLICATION.format(id="app:a", extra='    description: "\\U0000DFFF"\n'),
            id="yaml_long_escape",
        ),
        # PyYAML does not join an escaped pair into one character (YAML writes U+1F600
        # as \U0001F600), so the pair is two unpaired surrogates.
        pytest.param(
            _parse(parse_applications),
            "applications.yaml",
            APPLICATION.format(id="app:a", extra='    description: "\\ud83d\\ude00"\n'),
            id="yaml_escaped_pair",
        ),
        pytest.param(
            load_kev_feed, "kev.json", '{"vulnerabilities": [], "title": "\\udfff"}', id="kev"
        ),
        pytest.param(
            GraphService().load,
            "graph.json",
            '{"nodes": [], "edges": [], "x": "\\ud800"}',
            id="graph",
        ),
    ],
)
def test_unpaired_surrogate_is_a_parse_error(
    tmp_path: Path, parse: Callable[[Path], Any], file_name: str, body: str
) -> None:
    # The escape decodes to a str Python holds but cannot write as UTF-8: `validate`
    # passed, then `ingest` crashed writing graph.json (UnicodeEncodeError, exit 1).
    path = _write(tmp_path / file_name, body)

    with pytest.raises(ParseError, match="surrogate") as info:
        parse(path)

    assert str(path) in str(info.value)


def test_gate_policy_with_an_unpaired_surrogate_is_a_gate_error(tmp_path: Path) -> None:
    # A valid policy apart from the escape: `description` is free text pydantic passes.
    policy = _write(
        tmp_path / "policy.yaml",
        'version: "1.0"\nrules:\n  - name: floor\n    type: min_score\n'
        '    threshold: 1\n    description: "\\ud800"\n',
    )

    with pytest.raises(GateError, match="surrogate"):
        load_policy(policy)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("\\ud83d\\ude00", "\U0001f600"),  # a valid pair: one character
        ("\\\\ud800", "\\ud800"),  # an escaped backslash, then plain text
    ],
    ids=["escaped_pair", "escaped_backslash"],
)
def test_json_text_that_decodes_to_valid_unicode_is_accepted(
    tmp_path: Path, text: str, expected: str
) -> None:
    path = _write(tmp_path / "a.sarif", SARIF_MESSAGE.format(text=text))

    assert parse_sarif(path, **KW)[0].description == expected


# ---------------------------------------------------------- strict booleans (H-09)


@pytest.mark.parametrize("value", ['"false"', '"no"', "0", "1", "null"])
def test_control_enforced_accepts_only_a_native_boolean(tmp_path: Path, value: str) -> None:
    path = _write(tmp_path / "controls.yaml", CONTROL.format(extra=f"    enforced: {value}\n"))

    with pytest.raises(ParseError, match=r"controls\[0\]\.enforced"):
        parse_controls(path, **KW)


@pytest.mark.parametrize("field", ["has_sbom", "has_code_scanning", "has_secret_scanning"])
@pytest.mark.parametrize("value", ['"false"', '"no"', "0"])
def test_pipeline_flags_accept_only_a_native_boolean(
    tmp_path: Path, field: str, value: str
) -> None:
    path = _write(tmp_path / "pipelines.yaml", PIPELINE.format(extra=f"    {field}: {value}\n"))

    with pytest.raises(ParseError, match=rf"pipelines\[0\]\.{field}"):
        parse_pipelines(path, **KW)


@pytest.mark.parametrize(
    ("extra", "expected"),
    [
        ("", True),
        ("    enforced: true\n", True),
        ("    enforced: false\n", False),
        # YAML 1.1, which PyYAML implements, reads a bare `no` as the boolean false.
        ("    enforced: no\n", False),
    ],
)
def test_control_enforced_native_booleans_and_default(
    tmp_path: Path, extra: str, expected: bool
) -> None:
    path = _write(tmp_path / "controls.yaml", CONTROL.format(extra=extra))

    assert parse_controls(path, **KW)[0].enforced is expected


def test_pipeline_flags_native_booleans_and_default(tmp_path: Path) -> None:
    path = _write(
        tmp_path / "pipelines.yaml",
        PIPELINE.format(extra="    has_sbom: true\n    has_code_scanning: false\n"),
    )

    pipeline = parse_pipelines(path, **KW)[0]

    assert (pipeline.has_sbom, pipeline.has_code_scanning, pipeline.has_secret_scanning) == (
        True,
        False,
        False,
    )
