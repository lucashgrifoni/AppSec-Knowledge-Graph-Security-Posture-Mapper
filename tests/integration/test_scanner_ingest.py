"""Trivy, Grype, gitleaks and Dependabot findings must reach the applications they belong to.

None of these formats carries an application or repository field, so their findings used to
enter the graph with no `APP_HAS_FINDING` / `REPO_HAS_FINDING` edge: a gitleaks secret or a
critical Trivy CVE changed no score, and `secrets-active-in-default-branch` reported an empty
repository with an invented `main` branch. The demo workspace ships no scanner output, so the
ingestion loop for these formats had no coverage at all.

The link is declared per file in `findings/sources.yaml`. The fixtures live under
`tests/fixtures/scanners/` so the README Quickstart numbers, computed from the demo workspace,
do not move.
"""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.query_service import QueryService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import Finding
from appsec_kg.domain.enums import EntityKind, RelationshipType, Severity

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
SCANNERS = ROOT / "tests" / "fixtures" / "scanners"
SCANNER_FILES = sorted(p.name for p in SCANNERS.glob("*.json"))
SOURCES = yaml.safe_load((SCANNERS / "sources.yaml").read_text(encoding="utf-8"))["sources"]
LINKS = {entry["file"]: entry for entry in SOURCES}
NOW = datetime(2026, 4, 24, tzinfo=UTC)


@pytest.fixture
def workspace(tmp_path: Path) -> Path:
    target = tmp_path / "ws"
    shutil.copytree(DEMO, target)
    return target


def _add_scanner_files(workspace: Path) -> None:
    for name in SCANNER_FILES:
        shutil.copy(SCANNERS / name, workspace / "findings" / name)


def _write_sources(workspace: Path, entries: list[dict[str, str]]) -> None:
    (workspace / "findings" / "sources.yaml").write_text(
        yaml.safe_dump({"sources": entries}), encoding="utf-8"
    )


def _ingest(workspace: Path):
    bundle = IngestService(now=NOW).ingest(workspace)
    return bundle, GraphService().build(bundle)


def _findings_from(graph, file_name: str) -> list[Finding]:  # noqa: ANN001 - SecurityGraph
    source_path = f"findings/{file_name}"
    return [
        f
        for f in graph.nodes_by_kind(EntityKind.FINDING)
        if isinstance(f, Finding) and f.provenance.source_path == source_path
    ]


def _edges(graph, rel_type: RelationshipType) -> set[tuple[str, str]]:  # noqa: ANN001
    return {(e.source_id, e.target_id) for e in graph.edges_by_type(rel_type)}


def test_fixtures_cover_every_scanner_format() -> None:
    tools = {name.split(".")[-2] for name in SCANNER_FILES}
    assert tools == {"trivy", "grype", "gitleaks", "dependabot"}
    assert set(LINKS) == set(SCANNER_FILES), "every fixture must have a sources.yaml entry"


# ------------------------------------------------------------------------ linking


@pytest.mark.parametrize("file_name", SCANNER_FILES)
def test_sources_yaml_links_each_scanner_format(workspace: Path, file_name: str) -> None:
    _add_scanner_files(workspace)
    shutil.copy(SCANNERS / "sources.yaml", workspace / "findings" / "sources.yaml")

    bundle, graph = _ingest(workspace)
    findings = _findings_from(graph, file_name)
    link = LINKS[file_name]

    assert findings, f"{file_name} produced no finding"
    assert not [i for i in bundle.issues if i.code.startswith("scanner-source")]
    app_edges = _edges(graph, RelationshipType.APP_HAS_FINDING)
    repo_edges = _edges(graph, RelationshipType.REPO_HAS_FINDING)
    for finding in findings:
        assert finding.application_id == link.get("application_id")
        assert finding.repository_id == link.get("repository_id")
        assert ((link.get("application_id"), finding.id) in app_edges) is ("application_id" in link)
        assert ((link.get("repository_id"), finding.id) in repo_edges) is ("repository_id" in link)


def test_linked_scanner_findings_move_the_score(workspace: Path) -> None:
    _, baseline_graph = _ingest(workspace)
    baseline = {
        s.application_id: s for s in ScoringService(now=NOW).score_applications(baseline_graph)
    }

    _add_scanner_files(workspace)
    shutil.copy(SCANNERS / "sources.yaml", workspace / "findings" / "sources.yaml")
    _, graph = _ingest(workspace)
    after = {s.application_id: s for s in ScoringService(now=NOW).score_applications(graph)}

    # marketing-site: a critical Trivy finding linked to the application and a gitleaks
    # secret linked to its repository. admin-portal: a high Grype finding linked to both.
    expected = {
        "app:marketing-site": {
            ("SCR-001", f.id) for f in _findings_from(graph, "marketing-site.trivy.json")
        }
        | {("SCR-002", f.id) for f in _findings_from(graph, "marketing-site.gitleaks.json")},
        "app:admin-portal": {
            ("SCR-002", f.id) for f in _findings_from(graph, "admin-portal.grype.json")
        },
    }
    for app_id, factors in expected.items():
        seen = {(f.rule_id, f.related_entity_id) for f in after[app_id].negative_factors}
        assert factors <= seen, f"{app_id} is not penalized for its scanner findings"
        assert after[app_id].score() < baseline[app_id].score()
    # The critical finding also removes marketing-site's "no open critical" bonus.
    assert "SCR-BONUS-NO-CRIT" in {
        f.rule_id for f in baseline["app:marketing-site"].positive_factors
    }
    assert "SCR-BONUS-NO-CRIT" not in {
        f.rule_id for f in after["app:marketing-site"].positive_factors
    }
    assert after["app:marketing-site"].grade() != baseline["app:marketing-site"].grade()
    # legacy-docs belongs to no application, so its Dependabot alert moves no score.
    assert after["app:payments-api"].score() == baseline["app:payments-api"].score()


# ------------------------------------------------------ one output, several scopes

TWO_SCOPES = {"app:marketing-site": "repo:marketing-site", "app:admin-portal": "repo:admin-portal"}


@pytest.mark.parametrize("fixture", SCANNER_FILES)
def test_same_output_linked_to_two_scopes_counts_in_both(workspace: Path, fixture: str) -> None:
    """A finding id hashes the scanner's own coordinates (CVE, target, package, manifest,
    file:line), none of which names the repository. Two repositories with the same vulnerable
    entry in `package-lock.json` or `requirements.txt` therefore produce the same id. The loader
    used to deduplicate before applying the link, so the second file's copy was dropped: that
    application scored as if it had no such finding, and no warning said so.
    """
    _, baseline_graph = _ingest(workspace)
    baseline = {
        s.application_id: s for s in ScoringService(now=NOW).score_applications(baseline_graph)
    }
    tool = fixture.split(".")[-2]
    files: dict[str, tuple[str, str]] = {}
    for app_id, repo_id in TWO_SCOPES.items():
        name = f"{app_id.split(':', 1)[1]}.{tool}.json"
        shutil.copy(SCANNERS / fixture, workspace / "findings" / name)
        files[name] = (app_id, repo_id)
    _write_sources(
        workspace,
        [{"file": n, "application_id": a, "repository_id": r} for n, (a, r) in files.items()],
    )

    bundle, graph = _ingest(workspace)
    after = {s.application_id: s for s in ScoringService(now=NOW).score_applications(graph)}

    assert not [i for i in bundle.issues if i.code.startswith("scanner-")]
    app_edges = _edges(graph, RelationshipType.APP_HAS_FINDING)
    repo_edges = _edges(graph, RelationshipType.REPO_HAS_FINDING)
    ids_per_file = {}
    for name, (app_id, repo_id) in files.items():
        findings = _findings_from(graph, name)
        assert findings, f"{name}: its findings were dropped as duplicates of another file's"
        ids_per_file[name] = {f.id for f in findings}
        for finding in findings:
            assert (finding.application_id, finding.repository_id) == (app_id, repo_id)
            assert (app_id, finding.id) in app_edges
            assert (repo_id, finding.id) in repo_edges
        penalized = {f.related_entity_id for f in after[app_id].negative_factors}
        assert ids_per_file[name] <= penalized, f"{app_id} is not penalized for {name}"
        assert after[app_id].score() < baseline[app_id].score()
    first, second = ids_per_file.values()
    assert first.isdisjoint(second)


def test_same_output_twice_under_one_link_is_ingested_once(workspace: Path) -> None:
    """Scoping the id by its link must not turn a re-run of the same scan into a second finding."""
    shutil.copy(SCANNERS / "marketing-site.trivy.json", workspace / "findings")
    _write_sources(
        workspace, [{"file": "marketing-site.trivy.json", "application_id": "app:marketing-site"}]
    )
    _, once_graph = _ingest(workspace)
    once = ScoringService(now=NOW).score_applications(once_graph)

    shutil.copy(SCANNERS / "marketing-site.trivy.json", workspace / "findings" / "rerun.trivy.json")
    _write_sources(
        workspace,
        [
            {"file": "marketing-site.trivy.json", "application_id": "app:marketing-site"},
            {"file": "rerun.trivy.json", "application_id": "app:marketing-site"},
        ],
    )
    _, twice_graph = _ingest(workspace)
    twice = ScoringService(now=NOW).score_applications(twice_graph)

    trivy = [
        f
        for f in twice_graph.nodes_by_kind(EntityKind.FINDING)
        if isinstance(f, Finding) and f.tool == "trivy"
    ]
    assert len(trivy) == 1
    assert [s.to_dict() for s in twice] == [s.to_dict() for s in once]


# ------------------------------------------------------------------ unlinked input


def test_unlinked_scanner_file_is_reported_by_name(workspace: Path) -> None:
    _add_scanner_files(workspace)  # no sources.yaml at all

    bundle, graph = _ingest(workspace)

    unlinked = [i for i in bundle.issues if i.code == "scanner-source-unlinked"]
    assert {i.source_path for i in unlinked} == {f"findings/{n}" for n in SCANNER_FILES}
    assert {i.level for i in unlinked} == {"warning"}
    for issue in unlinked:
        assert issue.source_path is not None
        assert issue.source_path.rsplit("/", 1)[-1] in issue.message
        assert "findings/sources.yaml" in issue.message
    # Ingested, but explicitly not attributed to anything.
    for name in SCANNER_FILES:
        for finding in _findings_from(graph, name):
            assert finding.application_id is None
            assert finding.repository_id is None


def test_unlinked_scanner_files_change_no_score(workspace: Path) -> None:
    """No implicit linking: without a sources.yaml entry nothing is attributed by guesswork."""
    _, baseline_graph = _ingest(workspace)
    baseline = ScoringService(now=NOW).score_applications(baseline_graph)

    _add_scanner_files(workspace)
    _, graph = _ingest(workspace)
    after = ScoringService(now=NOW).score_applications(graph)

    assert [s.to_dict() for s in after] == [s.to_dict() for s in baseline]


def test_sources_entry_with_unknown_ids_is_reported_and_not_applied(workspace: Path) -> None:
    _add_scanner_files(workspace)
    _write_sources(
        workspace,
        [
            {
                "file": "marketing-site.gitleaks.json",
                "application_id": "app:does-not-exist",
                "repository_id": "repo:does-not-exist",
            }
        ],
    )

    bundle, graph = _ingest(workspace)

    unresolved = [i for i in bundle.issues if i.code == "scanner-source-unresolved"]
    assert len(unresolved) == 2
    assert {i.source_path for i in unresolved} == {"findings/marketing-site.gitleaks.json"}
    assert {i.level for i in unresolved} == {"warning"}
    assert any("app:does-not-exist" in i.message for i in unresolved)
    assert any("repo:does-not-exist" in i.message for i in unresolved)
    for finding in _findings_from(graph, "marketing-site.gitleaks.json"):
        assert finding.application_id is None
        assert finding.repository_id is None
    # The files with no entry at all are still reported individually.
    unlinked = {i.source_path for i in bundle.issues if i.code == "scanner-source-unlinked"}
    assert unlinked == {
        f"findings/{n}" for n in SCANNER_FILES if n != "marketing-site.gitleaks.json"
    }


# ------------------------------------------------------------------------ queries


def test_secrets_query_reports_the_linked_repository_and_its_branch(workspace: Path) -> None:
    """repo:legacy-docs declares `default_branch: master`, so a hard-coded `main` would show."""
    _add_scanner_files(workspace)
    _write_sources(
        workspace, [{"file": "marketing-site.gitleaks.json", "repository_id": "repo:legacy-docs"}]
    )
    _, graph = _ingest(workspace)

    rows = QueryService().run(graph, "secrets-active-in-default-branch").rows

    assert len(rows) == 1
    assert rows[0]["repository_id"] == "repo:legacy-docs"
    assert rows[0]["default_branch"] == "master"
    assert rows[0]["severity"] == Severity.HIGH.value


def test_secrets_query_does_not_invent_a_default_branch(workspace: Path) -> None:
    _add_scanner_files(workspace)  # gitleaks output with no repository link
    _, graph = _ingest(workspace)

    rows = QueryService().run(graph, "secrets-active-in-default-branch").rows

    assert len(rows) == 1
    assert rows[0]["repository_id"] == ""
    assert rows[0]["default_branch"] == "", "branch reported for a finding with no repository"
