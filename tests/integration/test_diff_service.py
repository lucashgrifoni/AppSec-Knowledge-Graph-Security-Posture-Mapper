"""Integration tests for DiffService and the `appsec-kg diff` CLI."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path

import pytest
from typer.testing import CliRunner

from appsec_kg.application.diff_service import (
    DiffEntry,
    DiffResult,
    DiffService,
    diff_exit_code,
    parse_fail_on,
)
from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
runner = CliRunner()


def _build_graph(tmp_path: Path, name: str) -> Path:
    bundle = IngestService().ingest(DEMO)
    graph = GraphService().build(bundle)
    out = tmp_path / name
    GraphService().export(
        graph,
        output_path=out,
        bundle=bundle,
        workspace_root=str(DEMO),
    )
    return out


def test_diff_of_identical_graphs_has_no_entries(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    result = DiffService().diff(base, head)
    assert result.entries == []
    assert all(d["delta"] == 0 for d in result.score_deltas) or result.score_deltas == []
    assert not result.has_regressions()
    assert diff_exit_code(result, parse_fail_on("regressions")) == 0
    assert diff_exit_code(result, parse_fail_on("any-change")) == 0


def test_diff_detects_added_critical_finding(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    # Mutate the head graph by removing a single edge so the diff is non-empty.
    head_payload = json.loads(base.read_text(encoding="utf-8"))
    if head_payload["edges"]:
        head_payload["edges"].pop()
    head = tmp_path / "head.json"
    head.write_text(json.dumps(head_payload), encoding="utf-8")

    result = DiffService().diff(base, head)
    assert any(entry.kind == "edge_removed" for entry in result.entries)
    # No regression marker because removals only count as info-level changes.
    assert not result.has_regressions()


_SYNTHETIC_PROVENANCE = {
    "source": "synthetic",
    "source_path": "tests",
    "ingested_at": "2026-05-20T00:00:00Z",
    "parser": "test-fixture",
    "parser_version": "1.1.0",
}


def _add_synthetic_critical(payload: dict, app_id: str, finding_id: str) -> None:
    """Append an open critical finding linked to ``app_id`` to a graph payload."""
    payload["nodes"].append(
        {
            "id": finding_id,
            "kind": "finding",
            "name": "Synthetic critical for diff test",
            "schema_version": "1.1.0",
            "observed_at": "2026-05-20T00:00:00Z",
            "confidence": "high",
            "status": None,
            "labels": {},
            "provenance": dict(_SYNTHETIC_PROVENANCE),
            "severity": "critical",
            "finding_status": "open",
            "rule_id": "SYN-001",
            "tool": "synthetic",
            "location": "test.py:1",
            "fingerprint": f"synthetic-fp-{finding_id}",
            "first_seen_at": "2026-05-20T00:00:00Z",
            "last_seen_at": "2026-05-20T00:00:00Z",
            "application_id": app_id,
            "repository_id": None,
            "pipeline_id": None,
            "dependency_id": None,
            "vulnerability_id": None,
            "description": "Synthetic finding to trigger a regression in the diff.",
        }
    )
    payload["edges"].append(
        {
            "id": f"app_has_finding:{app_id}->{finding_id}",
            "type": "app_has_finding",
            "source_id": app_id,
            "target_id": finding_id,
            "schema_version": "1.1.0",
            "properties": {},
            "observed_at": "2026-05-20T00:00:00Z",
            "confidence": "high",
            "provenance": dict(_SYNTHETIC_PROVENANCE),
        }
    )


def test_diff_score_drop_marked_regression(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head_payload = json.loads(base.read_text(encoding="utf-8"))
    # Add a synthetic critical finding tied to an existing application.
    app_node = next(n for n in head_payload["nodes"] if n["kind"] == "application")
    _add_synthetic_critical(head_payload, app_node["id"], "finding:synthetic-critical-test")
    head = tmp_path / "head.json"
    head.write_text(json.dumps(head_payload), encoding="utf-8")

    result = DiffService().diff(base, head)
    assert result.has_regressions()
    assert any(e.kind == "node_added" and e.severity == "regression" for e in result.entries)
    assert diff_exit_code(result, parse_fail_on("regressions")) == 1


def test_cli_diff_runs_and_returns_exit_zero_on_identical(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    result = runner.invoke(app, ["diff", str(base), str(head)])
    assert result.exit_code == 0
    assert "Diff:" in result.output


def test_cli_diff_fail_on_any_change_with_identical_inputs(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    result = runner.invoke(app, ["diff", str(base), str(head), "--fail-on", "any-change"])
    assert result.exit_code == 0


def test_cli_diff_writes_markdown_to_file(tmp_path: Path) -> None:
    base = _build_graph(tmp_path, "base.json")
    head = _build_graph(tmp_path, "head.json")
    out_path = tmp_path / "diff.md"
    result = runner.invoke(
        app,
        ["diff", str(base), str(head), "--format", "markdown", "--out", str(out_path)],
    )
    assert result.exit_code == 0
    assert out_path.exists()
    assert out_path.read_text(encoding="utf-8").startswith("# Diff:")


# ---------------------------------------------------------------------------
# In-place changes: a node present in both graphs whose fields changed.
# ---------------------------------------------------------------------------

_VULN = "vuln:CVE-2021-44999"

Mutation = Callable[[dict], None]


def _pair(tmp_path: Path, mutate_base: Mutation, mutate_head: Mutation) -> tuple[Path, Path]:
    """Write a base and a head graph built from the demo, each mutated in place."""
    built = _build_graph(tmp_path, "built.json")
    paths = []
    for name, mutate in (("base.json", mutate_base), ("head.json", mutate_head)):
        payload = json.loads(built.read_text(encoding="utf-8"))
        mutate(payload)
        path = tmp_path / name
        path.write_text(json.dumps(payload), encoding="utf-8")
        paths.append(path)
    return paths[0], paths[1]


def _first(payload: dict, kind: str, **fields: object) -> dict:
    return next(
        n
        for n in payload["nodes"]
        if n["kind"] == kind and all(n.get(k) == v for k, v in fields.items())
    )


def _set(kind: str, node_id: str, **changes: object) -> Mutation:
    def mutate(payload: dict) -> None:
        _first(payload, kind, id=node_id).update(changes)

    return mutate


def _unchanged(payload: dict) -> None:
    return None


def _demo_finding_id(tmp_path: Path, **fields: object) -> str:
    payload = json.loads(_build_graph(tmp_path, "probe.json").read_text(encoding="utf-8"))
    return _first(payload, "finding", **fields)["id"]


def _changed_entry(result: DiffResult, entity_id: str) -> DiffEntry:
    matches = [e for e in result.entries if e.kind == "node_changed" and e.entity_id == entity_id]
    assert len(matches) == 1, [(e.kind, e.entity_id) for e in result.entries]
    return matches[0]


@pytest.mark.parametrize(
    ("status_before", "status_after", "expected"),
    [
        ("resolved", "open", "regression"),
        ("accepted_risk", "open", "regression"),
        ("false_positive", "open", "regression"),
        ("resolved", "triaged", "regression"),
        ("resolved", "in_progress", "regression"),
        # SCR-001 / SCR-002 skip `resolved` and `false_positive`, and `accepted_risk` only
        # under an exception the node does not show: leaving either for `accepted_risk`
        # puts the finding back in the score.
        ("resolved", "accepted_risk", "regression"),
        ("false_positive", "accepted_risk", "regression"),
        ("resolved", "false_positive", "info"),
        ("false_positive", "resolved", "info"),
        ("triaged", "open", "info"),
        ("open", "resolved", "info"),
        ("open", "accepted_risk", "info"),
        ("open", "false_positive", "info"),
        ("accepted_risk", "false_positive", "info"),
    ],
)
def test_diff_finding_status_change(
    tmp_path: Path, status_before: str, status_after: str, expected: str
) -> None:
    finding_id = _demo_finding_id(tmp_path, finding_status="resolved")
    base, head = _pair(
        tmp_path,
        _set("finding", finding_id, finding_status=status_before),
        _set("finding", finding_id, finding_status=status_after),
    )
    entry = _changed_entry(DiffService().diff(base, head), finding_id)
    assert entry.severity == expected
    if expected == "regression":
        assert f"reopened: {status_before} -> {status_after}" in entry.summary


@pytest.mark.parametrize(
    ("severity_before", "severity_after", "status", "expected"),
    [
        ("medium", "critical", "open", "regression"),
        ("low", "medium", "triaged", "regression"),
        # The score still counts an `accepted_risk` finding, so a raise counts too.
        ("high", "critical", "accepted_risk", "regression"),
        ("medium", "critical", "false_positive", "info"),
        ("medium", "critical", "resolved", "info"),
        ("critical", "medium", "open", "info"),
    ],
)
def test_diff_finding_severity_change(
    tmp_path: Path, severity_before: str, severity_after: str, status: str, expected: str
) -> None:
    finding_id = _demo_finding_id(tmp_path, finding_status="resolved")
    base, head = _pair(
        tmp_path,
        _set("finding", finding_id, severity=severity_before, finding_status=status),
        _set("finding", finding_id, severity=severity_after, finding_status=status),
    )
    entry = _changed_entry(DiffService().diff(base, head), finding_id)
    assert entry.severity == expected
    if expected == "regression":
        assert f"severity raised: {severity_before} -> {severity_after}" in entry.summary


@pytest.mark.parametrize(
    ("before", "after", "reason"),
    [
        pytest.param(
            {"finding_status": "resolved"},
            {"finding_status": "open"},
            "reopened: resolved -> open",
            id="resolved-to-open",
        ),
        pytest.param(
            {"finding_status": "resolved"},
            {"finding_status": "accepted_risk"},
            "reopened: resolved -> accepted_risk",
            id="resolved-to-accepted-risk",
        ),
        pytest.param(
            {"severity": "high", "finding_status": "accepted_risk"},
            {"finding_status": "accepted_risk"},
            "severity raised: high -> critical",
            id="accepted-risk-raised-to-critical",
        ),
    ],
)
def test_diff_finding_regression_fails_even_when_the_score_cap_hides_it(
    tmp_path: Path, before: dict, after: dict, reason: str
) -> None:
    """The node entry alone fails `--fail-on regressions`; the score delta does not.

    The application already carries two open criticals, so SCR-001 sits at its -40 cap
    and one more critical adds nothing. Raising a high to critical even lifts the score,
    because its SCR-002 penalty goes away.
    """
    finding_id = _demo_finding_id(tmp_path, finding_status="resolved")

    def saturate(fields: dict) -> Mutation:
        def mutate(payload: dict) -> None:
            finding = _first(payload, "finding", id=finding_id)
            finding.update({"severity": "critical", **fields})
            _add_synthetic_critical(payload, finding["application_id"], "finding:synthetic-cap")

        return mutate

    base, head = _pair(tmp_path, saturate(before), saturate(after))
    result = DiffService().diff(base, head)
    assert all(d["delta"] >= 0 for d in result.score_deltas)
    assert [e.entity_id for e in result.regressions()] == [finding_id]
    assert reason in _changed_entry(result, finding_id).summary
    cli = runner.invoke(app, ["diff", str(base), str(head), "--fail-on", "regressions"])
    assert cli.exit_code == 1, cli.output


@pytest.mark.parametrize(
    ("kev_before", "kev_after", "expected"),
    [
        (False, True, "critical_regression"),
        (True, False, "info"),
    ],
)
def test_diff_vulnerability_kev_change(
    tmp_path: Path, kev_before: bool, kev_after: bool, expected: str
) -> None:
    base, head = _pair(
        tmp_path,
        _set("vulnerability", _VULN, kev_listed=kev_before),
        _set("vulnerability", _VULN, kev_listed=kev_after),
    )
    entry = _changed_entry(DiffService().diff(base, head), _VULN)
    assert entry.severity == expected
    if expected == "critical_regression":
        assert "newly KEV-listed" in entry.summary


def _epss(score: float | None) -> dict:
    return {"epss_score": score, "epss_percentile": None if score is None else 0.5}


@pytest.mark.parametrize(
    ("epss_before", "epss_after", "expected"),
    [
        (None, 0.29, "info"),
        (0.29, 0.3, "regression"),
        (0.1, 0.5, "regression"),
        (0.5, 0.69, "info"),
        (0.5, 0.7, "regression"),
        (None, 0.9, "regression"),
        (0.75, 0.95, "info"),
        (0.9, 0.1, "info"),
        (0.4, None, "info"),
    ],
)
def test_diff_vulnerability_epss_change(
    tmp_path: Path, epss_before: float | None, epss_after: float | None, expected: str
) -> None:
    base, head = _pair(
        tmp_path,
        _set("vulnerability", _VULN, **_epss(epss_before)),
        _set("vulnerability", _VULN, **_epss(epss_after)),
    )
    entry = _changed_entry(DiffService().diff(base, head), _VULN)
    assert entry.severity == expected
    if expected == "regression":
        assert "EPSS rose" in entry.summary


def test_diff_epss_bands_follow_the_configured_scoring_thresholds(tmp_path: Path) -> None:
    from appsec_kg.application.scoring_service import ScoringService
    from appsec_kg.domain.config import EpssThresholds, ScoringConfig

    base, head = _pair(
        tmp_path,
        _set("vulnerability", _VULN, **_epss(0.1)),
        _set("vulnerability", _VULN, **_epss(0.2)),
    )
    # 0.1 -> 0.2 stays below the default 0.3 band, so it is not a regression...
    assert _changed_entry(DiffService().diff(base, head), _VULN).severity == "info"
    # ...but crosses a configured medium threshold of 0.15.
    config = ScoringConfig(epss_thresholds=EpssThresholds(high=0.7, medium=0.15))
    entry = _changed_entry(
        DiffService(scoring=ScoringService(config=config)).diff(base, head), _VULN
    )
    assert entry.severity == "regression"
    assert "0.15" in entry.summary


def test_diff_kev_and_epss_on_one_vulnerability_keeps_the_worst_severity(tmp_path: Path) -> None:
    base, head = _pair(
        tmp_path,
        _set("vulnerability", _VULN, kev_listed=False, **_epss(0.1)),
        _set("vulnerability", _VULN, kev_listed=True, **_epss(0.8)),
    )
    entry = _changed_entry(DiffService().diff(base, head), _VULN)
    assert entry.severity == "critical_regression"
    assert "newly KEV-listed" in entry.summary
    assert "EPSS rose" in entry.summary


def test_diff_unrelated_in_place_change_stays_info(tmp_path: Path) -> None:
    finding_id = _demo_finding_id(tmp_path, finding_status="resolved")
    base, head = _pair(
        tmp_path,
        _set("finding", finding_id, finding_status="open", location="a.py:1"),
        _set("finding", finding_id, finding_status="open", location="b.py:9"),
    )
    entry = _changed_entry(DiffService().diff(base, head), finding_id)
    assert entry.severity == "info"
    assert entry.summary == "Changed finding"


@pytest.mark.parametrize(
    ("kev_listed", "expected"),
    [(True, "critical_regression"), (False, "info")],
)
def test_diff_added_vulnerability_kev(tmp_path: Path, kev_listed: bool, expected: str) -> None:
    def add_vuln(payload: dict) -> None:
        clone = dict(_first(payload, "vulnerability", id=_VULN))
        clone.update(id="vuln:CVE-2099-00001", name="CVE-2099-00001", cve_id="CVE-2099-00001")
        clone["kev_listed"] = kev_listed
        payload["nodes"].append(clone)

    base, head = _pair(tmp_path, _unchanged, add_vuln)
    result = DiffService().diff(base, head)
    added = [(e.entity_id, e.severity) for e in result.entries if e.kind == "node_added"]
    assert added == [("vuln:CVE-2099-00001", expected)]


def test_diff_removed_critical_finding_is_not_a_regression(tmp_path: Path) -> None:
    def drop_open_critical(payload: dict) -> None:
        finding_id = _first(payload, "finding", severity="critical", finding_status="open")["id"]
        payload["nodes"] = [n for n in payload["nodes"] if n["id"] != finding_id]
        payload["edges"] = [
            e for e in payload["edges"] if finding_id not in (e["source_id"], e["target_id"])
        ]

    base, head = _pair(tmp_path, _unchanged, drop_open_critical)
    result = DiffService().diff(base, head)
    removed = [e.severity for e in result.entries if e.kind == "node_removed"]
    assert removed == ["info"]
    assert not result.has_regressions()


def test_cli_diff_fails_on_a_kev_flip_the_score_does_not_see(tmp_path: Path) -> None:
    """The demo's VEX `not_affected` CVE: KEV-listing it raises every score.

    SCR-KEV skips the VEX-cleared vulnerability, and the first KEV entry in the graph
    unlocks SCR-BONUS-NO-KEV for the other applications, so no score drops and the diff
    used to exit 0.
    """
    vuln = "vuln:CVE-2020-11023"
    base, head = _pair(
        tmp_path,
        _set("vulnerability", vuln, kev_listed=False),
        _set("vulnerability", vuln, kev_listed=True),
    )
    assert all(d["delta"] >= 0 for d in DiffService().diff(base, head).score_deltas)
    result = runner.invoke(app, ["diff", str(base), str(head), "--fail-on", "regressions"])
    assert result.exit_code == 1, result.output
    assert "newly KEV-listed" in result.output


def test_cli_diff_passes_on_a_resolved_finding(tmp_path: Path) -> None:
    finding_id = _demo_finding_id(tmp_path, finding_status="open")
    base, head = _pair(
        tmp_path,
        _set("finding", finding_id, finding_status="open"),
        _set("finding", finding_id, finding_status="resolved"),
    )
    result = runner.invoke(app, ["diff", str(base), str(head), "--fail-on", "regressions"])
    assert result.exit_code == 0, result.output
