"""Property: whatever a file contains, reading it raises nothing but an AppSecKgError.

Every parser entry point, plus the ``graph.json`` loader, is fed three kinds of input:

* **mutated real documents**: a document the parser accepts (from the demo workspace,
  the test fixtures, or a minimal inline one), with one to three random subtrees replaced
  by arbitrary JSON or deleted. This is what reaches the nested code: a list where a
  mapping was expected, a number where a string was, a missing key three levels down;
* **arbitrary JSON or YAML documents** of any shape;
* **arbitrary bytes**, including ones that are not UTF-8.

The parser may accept the input or reject it with a ``ParseError`` (the CLI's
``PARSE_ERROR``, exit 2). Any other exception is a traceback and exit 1 for the user,
and fails the property.

Random generation stays small, so ``test_adversarial_input_is_refused`` adds, for every
entry point, the inputs it cannot reach cheaply and that each crashed something: nesting
past the recursion limit, an integer over 4300 digits, an unpaired ``\\ud800`` escape and,
for the EPSS CSV, a field over the csv module's 131072-character limit. Those must be
refused, not accepted.
"""

from __future__ import annotations

import contextlib
import copy
import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import cache
from pathlib import Path
from typing import Any

import pytest
import yaml
from hypothesis import given
from hypothesis import strategies as st

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.errors import AppSecKgError
from appsec_kg.infrastructure.parsers.catalog_parser import (
    parse_applications,
    parse_owners,
    parse_repositories,
    parse_services,
)
from appsec_kg.infrastructure.parsers.controls_parser import (
    parse_controls,
    parse_exceptions,
    parse_policies,
)
from appsec_kg.infrastructure.parsers.cyclonedx_parser import parse_cyclonedx
from appsec_kg.infrastructure.parsers.epss_parser import load_epss_feed
from appsec_kg.infrastructure.parsers.kev_parser import load_kev_feed
from appsec_kg.infrastructure.parsers.opencre_parser import load_opencre_cache
from appsec_kg.infrastructure.parsers.osv_parser import parse_osv
from appsec_kg.infrastructure.parsers.pipeline_parser import parse_pipelines
from appsec_kg.infrastructure.parsers.releases_parser import parse_releases
from appsec_kg.infrastructure.parsers.sarif_parser import parse_sarif
from appsec_kg.infrastructure.parsers.scanner_parsers import (
    parse_dependabot_alerts,
    parse_gitleaks,
    parse_grype,
    parse_trivy,
)
from appsec_kg.infrastructure.parsers.scanner_sources_parser import parse_scanner_sources
from appsec_kg.infrastructure.parsers.spdx_parser import parse_spdx
from appsec_kg.infrastructure.parsers.vex_parser import parse_vex

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
FIXTURES = ROOT / "tests" / "fixtures"
NOW = datetime(2026, 4, 24, tzinfo=UTC)

SPDX_SEED = {
    "spdxVersion": "SPDX-2.3",
    "documentNamespace": "https://example.com/sboms/payments-api",
    "name": "payments-api",
    "packages": [
        {"name": "payments-api", "versionInfo": "1.0.0"},
        {
            "name": "requests",
            "versionInfo": "2.31.0",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE_MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:pypi/requests@2.31.0",
                }
            ],
        },
    ],
}
OPENVEX_SEED = {
    "@context": "https://openvex.dev/ns/v0.2.0",
    "author": "Security Team",
    "timestamp": "2026-05-01T12:00:00Z",
    "statements": [
        {
            "vulnerability": {"name": "CVE-2020-11023"},
            "products": [{"@id": "pkg:npm/jquery@3.4.1"}],
            "status": "not_affected",
            "justification": "vulnerable_code_not_in_execute_path",
        }
    ],
}
EPSS_JSON_SEED = {
    "score_date": "2026-05-15T00:00:00+0000",
    "data": [{"cve": "CVE-2020-11023", "epss": 0.04, "percentile": 0.71}],
}


@dataclass(frozen=True)
class Case:
    """One parser entry point: how to call it, what its files look like, a valid seed."""

    name: str
    parse: Callable[[Path], Any]
    file_name: str
    syntax: str  # "json", "yaml" or "csv"
    seed: Callable[[], Any]


def _entry(parser: Callable[..., Any]) -> Callable[[Path], Any]:
    return lambda path: parser(path, ingested_at=NOW, source_path="property/input")


def _json_file(path: Path) -> Callable[[], Any]:
    return lambda: json.loads(path.read_text(encoding="utf-8"))


def _yaml_file(path: Path) -> Callable[[], Any]:
    return lambda: yaml.safe_load(path.read_text(encoding="utf-8"))


@cache
def _demo_graph() -> dict[str, Any]:
    bundle = IngestService(now=NOW).ingest(DEMO)
    return GraphService().build(bundle).to_dict()


CASES = [
    Case("owners", _entry(parse_owners), "owners.yaml", "yaml", _yaml_file(DEMO / "catalog/owners.yaml")),
    Case("applications", _entry(parse_applications), "applications.yaml", "yaml", _yaml_file(DEMO / "catalog/applications.yaml")),
    Case("repositories", _entry(parse_repositories), "repositories.yaml", "yaml", _yaml_file(DEMO / "catalog/repositories.yaml")),
    Case("services", _entry(parse_services), "services.yaml", "yaml", _yaml_file(DEMO / "catalog/services.yaml")),
    Case("pipelines", _entry(parse_pipelines), "pipelines.yaml", "yaml", _yaml_file(DEMO / "pipelines/pipelines.yaml")),
    Case("policies", _entry(parse_policies), "policies.yaml", "yaml", _yaml_file(DEMO / "controls/policies.yaml")),
    Case("controls", _entry(parse_controls), "controls.yaml", "yaml", _yaml_file(DEMO / "controls/controls.yaml")),
    Case("exceptions", _entry(parse_exceptions), "exceptions.yaml", "yaml", _yaml_file(DEMO / "controls/exceptions.yaml")),
    Case("releases", _entry(parse_releases), "releases.yaml", "yaml", _yaml_file(DEMO / "releases/releases.yaml")),
    Case("scanner_sources", parse_scanner_sources, "sources.yaml", "yaml", _yaml_file(FIXTURES / "scanners/sources.yaml")),
    Case("sarif", _entry(parse_sarif), "code.sarif", "json", _json_file(DEMO / "findings/code-scanning.sarif")),
    Case("cyclonedx", _entry(parse_cyclonedx), "app.cyclonedx.json", "json", _json_file(DEMO / "sbom/payments-api.cyclonedx.json")),
    Case("spdx", _entry(parse_spdx), "app.spdx.json", "json", lambda: SPDX_SEED),
    Case("osv", _entry(parse_osv), "osv.json", "json", _json_file(DEMO / "findings/osv/osv-payments-api.json")),
    Case("cyclonedx_vex", _entry(parse_vex), "app.vex.json", "json", _json_file(DEMO / "vex/marketing-site.vex.json")),
    Case("openvex", _entry(parse_vex), "app.openvex.json", "json", lambda: OPENVEX_SEED),
    Case("trivy", _entry(parse_trivy), "a.trivy.json", "json", _json_file(FIXTURES / "scanners/marketing-site.trivy.json")),
    Case("grype", _entry(parse_grype), "a.grype.json", "json", _json_file(FIXTURES / "scanners/admin-portal.grype.json")),
    Case("gitleaks", _entry(parse_gitleaks), "a.gitleaks.json", "json", _json_file(FIXTURES / "scanners/marketing-site.gitleaks.json")),
    Case("dependabot", _entry(parse_dependabot_alerts), "a.dependabot.json", "json", _json_file(FIXTURES / "scanners/legacy-docs.dependabot.json")),
    Case("kev", load_kev_feed, "kev.json", "json", _json_file(FIXTURES / "kev_demo.json")),
    Case("opencre", load_opencre_cache, "opencre.json", "json", _json_file(FIXTURES / "opencre_demo.json")),
    Case("epss_json", load_epss_feed, "epss.json", "json", lambda: EPSS_JSON_SEED),
    Case("epss_csv", load_epss_feed, "epss.csv", "csv", lambda: (FIXTURES / "epss_demo.csv").read_text(encoding="utf-8")),
    Case("graph", GraphService().load, "graph.json", "json", _demo_graph),
]  # fmt: skip


# ------------------------------------------------------------------------ strategies

_SCALARS = (
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats()
    | st.text(max_size=12)
    | st.sampled_from(["2026-04-01T00:00:00Z", "CVE-2021-44228", "pkg:npm/a@1", "true", "0"])
)
JSON_VALUES = st.recursive(
    _SCALARS,
    lambda children: (
        st.lists(children, max_size=3) | st.dictionaries(st.text(max_size=8), children, max_size=3)
    ),
    max_leaves=8,
)


def _paths(node: Any, prefix: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    yield prefix
    if isinstance(node, dict):
        for key, child in node.items():
            yield from _paths(child, (*prefix, key))
    elif isinstance(node, list):
        for index, child in enumerate(node):
            yield from _paths(child, (*prefix, index))


def _parent(document: Any, path: tuple[Any, ...]) -> Any:
    for step in path[:-1]:
        document = document[step]
    return document


@st.composite
def _mutated(draw: st.DrawFn, seed: Any) -> Any:
    """``seed`` with one to three subtrees replaced by arbitrary JSON, or deleted."""
    document = copy.deepcopy(seed)
    for _ in range(draw(st.integers(min_value=1, max_value=3))):
        target = draw(st.sampled_from(list(_paths(document))))
        if target and draw(st.booleans()):
            del _parent(document, target)[target[-1]]
        elif target:
            _parent(document, target)[target[-1]] = draw(JSON_VALUES)
        else:
            document = draw(JSON_VALUES)
    return document


# libyaml's emitter when available: several times faster, and only the test side uses it.
_YAML_DUMPER = getattr(yaml, "CSafeDumper", yaml.SafeDumper)


def _serialize(syntax: str, document: Any) -> bytes:
    if syntax == "yaml":
        return yaml.dump(document, Dumper=_YAML_DUMPER, allow_unicode=True).encode("utf-8")
    return json.dumps(document, ensure_ascii=False).encode("utf-8")


def _csv_lines(seed: str) -> st.SearchStrategy[bytes]:
    """The seed's header (after its optional ``#model_version`` line), then rows.

    Rows are seed rows or comma-joined random fields. Starting with the header lets most
    examples reach the row code; arbitrary text and bytes still cover a bad header.
    """
    comment, header, *rows = seed.splitlines()
    prefix = st.sampled_from([[comment, header], [header]])
    row = st.sampled_from(rows) | st.lists(st.text(max_size=12), max_size=4).map(",".join)
    return st.tuples(prefix, st.lists(row, max_size=6)).map(
        lambda parts: "\n".join(parts[0] + parts[1]).encode("utf-8")
    )


@cache
def _inputs(case: Case) -> st.SearchStrategy[bytes]:
    seed = case.seed()
    if case.syntax == "csv":
        structured = _csv_lines(seed)
        documents = st.text().map(lambda text: text.encode("utf-8"))
    else:
        structured = _mutated(seed).map(lambda doc: _serialize(case.syntax, doc))
        documents = JSON_VALUES.map(lambda doc: _serialize(case.syntax, doc))
    # Mutated real documents get half the budget: they are what reaches nested code.
    return st.one_of(structured, structured, documents, st.binary(max_size=256))


# --------------------------------------------------------------------------- property


@pytest.fixture(scope="module")
def workdir(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("robustness")


@pytest.mark.parametrize("case", CASES, ids=[case.name for case in CASES])
@given(data=st.data())
def test_parser_raises_only_appseckg_errors(case: Case, workdir: Path, data: st.DataObject) -> None:
    path = workdir / case.file_name
    path.write_bytes(data.draw(_inputs(case), label="file content"))

    # Accepting the input and rejecting it with an AppSecKgError are both fine.
    with contextlib.suppress(AppSecKgError):
        case.parse(path)


# ------------------------------------------------------------------ adversarial inputs

# Random generation does not reach these cheaply: its documents stay a few levels deep,
# its integers far below 4300 digits, its CSV fields short, and Hypothesis draws no
# surrogates. Each still ended in a traceback somewhere after the malformed-input fix.
_PLACEHOLDER = "UNPAIRED-SURROGATE-PLACEHOLDER"


def _with_unpaired_surrogate(case: Case) -> bytes:
    """The seed plus one extra field holding a lone ``\\ud800`` escape.

    The field is unknown to every parser, so without a Unicode check the file is accepted
    and the surrogate reaches whatever writes or prints it.
    """
    document = copy.deepcopy(case.seed())
    target = (
        document if isinstance(document, dict) else next(i for i in document if isinstance(i, dict))
    )
    target["x-note"] = _PLACEHOLDER
    if case.syntax == "json":
        return json.dumps(document).replace(_PLACEHOLDER, "\\ud800").encode("utf-8")
    return _serialize("yaml", document).replace(_PLACEHOLDER.encode(), b'"\\ud800"')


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


_DOCUMENT_KINDS = (
    "nesting_past_the_recursion_limit",
    "integer_over_4300_digits",
    "unpaired_surrogate",
)
_CSV_KINDS = ("csv_row_field_over_limit", "csv_header_field_over_limit")


def _adversarial(case: Case, kind: str) -> bytes:
    json_syntax = case.syntax == "json"
    if kind == "nesting_past_the_recursion_limit":
        if json_syntax:
            text = '{"x": ' + "[" * 100_000 + "]" * 100_000 + "}"
        else:
            # PyYAML's composer exhausts the default 1000-frame limit at about 330 levels;
            # 600 keeps a margin, while every 1000 more levels costs ~1 s under coverage.
            text = "x: " + "[" * 600 + "]" * 600 + "\n"
    elif kind == "integer_over_4300_digits":
        text = '{"x": ' + "1" * 5000 + "}" if json_syntax else "x: " + "1" * 5000 + "\n"
    elif kind == "unpaired_surrogate":
        return _with_unpaired_surrogate(case)
    elif kind == "csv_row_field_over_limit":
        text = "cve,epss,percentile\nCVE-2020-11023," + "0" * 200_000 + ",0.5\n"
    else:
        text = "cve,epss,percentile," + "h" * 200_000 + "\n"
    return text.encode("utf-8")


ADVERSARIAL = [
    pytest.param(case, kind, id=f"{case.name}-{kind}")
    for case in CASES
    for kind in (_CSV_KINDS if case.syntax == "csv" else _DOCUMENT_KINDS)
]


@pytest.mark.parametrize(("case", "kind"), ADVERSARIAL)
def test_adversarial_input_is_refused(case: Case, kind: str, workdir: Path) -> None:
    path = workdir / case.file_name
    path.write_bytes(_adversarial(case, kind))

    if kind == "nesting_past_the_recursion_limit" and case.syntax == "json" and DEEP_JSON_DECODES:
        # The document is valid JSON on this interpreter: a parser may accept it (the deep
        # value sits under a key it ignores) or refuse it, but only with an AppSecKgError.
        with contextlib.suppress(AppSecKgError):
            case.parse(path)
        return

    with pytest.raises(AppSecKgError):
        case.parse(path)


def test_every_seed_is_accepted(workdir: Path) -> None:
    """A mutation of an input the parser already rejects would prove nothing."""
    for case in CASES:
        path = workdir / case.file_name
        seed = case.seed()
        path.write_bytes(
            seed.encode("utf-8") if case.syntax == "csv" else _serialize(case.syntax, seed)
        )

        case.parse(path)
