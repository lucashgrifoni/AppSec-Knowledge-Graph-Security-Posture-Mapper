"""A VEX statement clears a vulnerability only for the product and component it names.

Statements used to be matched by vulnerability id alone, and ingest linked only the latest
statement per vulnerability. In the demo, `vex/payments-api.vex.json` (product
`app:payments-api`, component `pkg:pypi/lodash-compat@4.17.15`) declared CVE-2020-11023
`not_affected`, and the Marketing Site, whose jquery carries that CVE, got the
`SCR-BONUS-VEX` for it. A statement now applies to an application and one of its
dependencies only when:

* its product (CycloneDX VEX `metadata`, or a target that names an application) is that
  application, if it names one this workspace catalogs; and
* its target, when it names a component rather than an application, is that dependency.

A statement that names no catalogued product still applies wherever the vulnerability is
(restricted to its component, if any), and ingest warns `vex-statement-unscoped`. Among the
statements that apply, the latest still wins, and ingest links the latest per scope, not
per vulnerability.
"""

from __future__ import annotations

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.ingest_service import IngestService
from appsec_kg.application.parse_result import ParsedBundle
from appsec_kg.application.relationship_deriver import RelationshipDeriver
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import (
    Application,
    Dependency,
    Provenance,
    Repository,
    VexStatement,
    Vulnerability,
)
from appsec_kg.domain.enums import ExposureType, RelationshipType, Severity, VexState
from appsec_kg.domain.relationships import make_edge

ROOT = Path(__file__).resolve().parents[2]
DEMO = ROOT / "examples" / "demo-workspace"
NOW = datetime(2026, 9, 1, tzinfo=UTC)
PROV = Provenance(source="test", ingested_at=NOW, parser="test")
CVE = "CVE-2024-0001"
VULN = "vuln:CVE-2024-0001"
LIB = "pkg:npm/lib@1.0.0"
OTHER = "pkg:npm/other@2.0.0"
DEP_LIB = f"dep:{LIB}"
DEP_OTHER = f"dep:{OTHER}"
BOTH = {DEP_LIB, DEP_OTHER}


def _statement(
    statement_id: str = "vex:1",
    *,
    product: str | None = None,
    target: str | None = None,
    state: VexState = VexState.NOT_AFFECTED,
    issued_at: datetime = NOW,
) -> VexStatement:
    return VexStatement(
        id=statement_id,
        name=statement_id,
        observed_at=NOW,
        provenance=PROV,
        state=state,
        issuer="vendor",
        issued_at=issued_at,
        affected_vulnerability_id=CVE,
        product_id=product,
        affected_target_id=target,
        statement_format="cyclonedx_vex",
    )


def _bundle(
    *statements: VexStatement, kev: bool = False, epss: float | None = None
) -> ParsedBundle:
    """Apps A and B, each with `lib` and `other`; both packages carry the same high CVE."""
    bundle = ParsedBundle()
    for key in ("a", "b"):
        bundle.applications.append(
            Application(
                id=f"app:{key}",
                name=f"App {key.upper()}",
                observed_at=NOW,
                provenance=PROV,
                exposure=ExposureType.INTERNET_FACING,
            )
        )
        bundle.repositories.append(
            Repository(
                id=f"repo:{key}",
                name=f"repo-{key}",
                observed_at=NOW,
                provenance=PROV,
                application_id=f"app:{key}",
            )
        )
    for purl, name, version in ((LIB, "lib", "1.0.0"), (OTHER, "other", "2.0.0")):
        bundle.dependencies.append(
            Dependency(
                id=f"dep:{purl}",
                name=name,
                observed_at=NOW,
                provenance=PROV,
                package_name=name,
                version=version,
                ecosystem="npm",
                purl=purl,
            )
        )
    bundle.vulnerabilities.append(
        Vulnerability(
            id=VULN,
            name=CVE,
            observed_at=NOW,
            provenance=PROV,
            cve_id=CVE,
            severity=Severity.HIGH,
            kev_listed=kev,
            epss_score=epss,
        )
    )
    for repo in ("repo:a", "repo:b"):
        for dep in (DEP_LIB, DEP_OTHER):
            bundle.relationships.append(
                make_edge(
                    RelationshipType.REPO_HAS_DEPENDENCY,
                    repo,
                    dep,
                    observed_at=NOW,
                    provenance=PROV,
                )
            )
    for dep in (DEP_LIB, DEP_OTHER):
        bundle.relationships.append(
            make_edge(
                RelationshipType.DEPENDENCY_HAS_VULNERABILITY,
                dep,
                VULN,
                observed_at=NOW,
                provenance=PROV,
            )
        )
    bundle.vex_statements.extend(statements)
    RelationshipDeriver(now=NOW).derive(bundle)
    return bundle


def _outcome(bundle: ParsedBundle) -> dict[str, tuple[set[str], bool]]:
    """Per application: the dependencies still charged `SCR-004`, and whether a bonus fired."""
    graph = GraphService().build(bundle)
    outcome: dict[str, tuple[set[str], bool]] = {}
    for score in ScoringService(now=NOW).score_applications(graph):
        charged = {f.related_entity_id for f in score.negative_factors if f.rule_id == "SCR-004"}
        bonus = any(f.rule_id == "SCR-BONUS-VEX" for f in score.positive_factors)
        outcome[score.application_id] = (charged, bonus)
    return outcome


def _unscoped_warnings(bundle: ParsedBundle) -> list[str | None]:
    return [i.entity_id for i in bundle.issues if i.code == "vex-statement-unscoped"]


# (product, target, what A keeps charged and its bonus, the same for B)
SCOPES = [
    pytest.param("app:a", LIB, ({DEP_OTHER}, True), (BOTH, False), id="product-and-component"),
    pytest.param("app:a", None, (set(), True), (BOTH, False), id="product-only"),
    pytest.param("App A", None, (set(), True), (BOTH, False), id="product-by-name"),
    pytest.param(None, "app:a", (set(), True), (BOTH, False), id="target-names-the-application"),
    pytest.param("app:a", "pkg:npm/absent@9", (BOTH, False), (BOTH, False), id="component-absent"),
    pytest.param(None, LIB, ({DEP_OTHER}, True), ({DEP_OTHER}, True), id="component-only"),
    pytest.param("app:unknown", None, (set(), True), (set(), True), id="uncatalogued-product"),
    pytest.param(None, None, (set(), True), (set(), True), id="no-scope"),
]


@pytest.mark.parametrize(("product", "target", "app_a", "app_b"), SCOPES)
def test_a_statement_clears_only_the_product_and_component_it_names(
    product: str | None,
    target: str | None,
    app_a: tuple[set[str], bool],
    app_b: tuple[set[str], bool],
) -> None:
    outcome = _outcome(_bundle(_statement(product=product, target=target)))

    assert outcome == {"app:a": app_a, "app:b": app_b}


@pytest.mark.parametrize(
    ("product", "target", "warned"),
    [
        pytest.param("app:a", LIB, False, id="product-and-component"),
        pytest.param("App A", None, False, id="product-by-name"),
        pytest.param(None, "app:a", False, id="target-names-the-application"),
        pytest.param(None, LIB, True, id="component-only"),
        pytest.param("app:unknown", None, True, id="uncatalogued-product"),
        pytest.param(None, None, True, id="no-scope"),
    ],
)
def test_ingest_warns_about_a_clearing_statement_with_no_catalogued_product(
    product: str | None, target: str | None, warned: bool
) -> None:
    bundle = _bundle(_statement(product=product, target=target))

    assert _unscoped_warnings(bundle) == (["vex:1"] if warned else [])


def test_an_unscoped_statement_that_clears_nothing_raises_no_warning() -> None:
    bundle = _bundle(_statement(state=VexState.AFFECTED))

    assert _unscoped_warnings(bundle) == []


def test_statements_for_two_products_are_both_linked_and_applied() -> None:
    """The latest statement per vulnerability used to be the only one linked."""
    older = _statement("vex:a", product="app:a", issued_at=datetime(2026, 1, 1, tzinfo=UTC))
    newer = _statement(
        "vex:b",
        product="app:b",
        state=VexState.AFFECTED,
        issued_at=datetime(2026, 2, 1, tzinfo=UTC),
    )
    bundle = _bundle(older, newer)

    linked = {
        r.source_id
        for r in bundle.relationships
        if r.type is RelationshipType.VEX_AFFECTS_VULNERABILITY
    }
    assert linked == {"vex:a", "vex:b"}
    assert _outcome(bundle) == {"app:a": (set(), True), "app:b": (BOTH, False)}


def test_the_latest_statement_that_applies_wins() -> None:
    """A newer product statement overrides an older unscoped one for that product only."""
    unscoped = _statement("vex:all", issued_at=datetime(2026, 1, 1, tzinfo=UTC))
    for_a = _statement(
        "vex:a",
        product="app:a",
        state=VexState.AFFECTED,
        issued_at=datetime(2026, 2, 1, tzinfo=UTC),
    )

    outcome = _outcome(_bundle(unscoped, for_a))

    assert outcome == {"app:a": (BOTH, False), "app:b": (set(), True)}


def test_within_one_scope_the_latest_statement_still_replaces_the_older() -> None:
    older = _statement("vex:old", product="app:a", issued_at=datetime(2026, 1, 1, tzinfo=UTC))
    newer = _statement(
        "vex:new",
        product="app:a",
        state=VexState.AFFECTED,
        issued_at=datetime(2026, 2, 1, tzinfo=UTC),
    )
    bundle = _bundle(older, newer)

    linked = [
        r.source_id
        for r in bundle.relationships
        if r.type is RelationshipType.VEX_AFFECTS_VULNERABILITY
    ]
    assert linked == ["vex:new"]
    assert _outcome(bundle)["app:a"] == (BOTH, False)


def test_kev_and_epss_penalties_are_cleared_only_in_the_product_named() -> None:
    graph = GraphService().build(_bundle(_statement(product="app:a"), kev=True, epss=0.9))
    scores = {s.application_id: s for s in ScoringService(now=NOW).score_applications(graph)}

    def rules(app_id: str) -> set[str]:
        return {f.rule_id for f in scores[app_id].negative_factors}

    assert not rules("app:a") & {"SCR-KEV", "SCR-EPSS"}
    assert {"SCR-KEV", "SCR-EPSS"} <= rules("app:b")


# --------------------------------------------------------------------------- demo


def _demo_scores(workspace: Path) -> dict[str, list[str]]:
    graph = GraphService().build(IngestService(now=NOW).ingest(workspace))
    return {
        s.application_id: [
            f.description for f in s.positive_factors if f.rule_id == "SCR-BONUS-VEX"
        ]
        for s in ScoringService(now=NOW).score_applications(graph)
    }


def test_the_demo_vex_clears_the_marketing_site_jquery_cve_it_names() -> None:
    bonuses = _demo_scores(DEMO)

    assert bonuses == {
        "app:payments-api": [],
        "app:admin-portal": [],
        "app:marketing-site": [
            "Vulnerability CVE-2020-11023 declared not_affected by VEX from Marketing Team."
        ],
    }


def test_the_old_demo_payments_statement_no_longer_clears_the_marketing_site(
    tmp_path: Path,
) -> None:
    """The statement the demo shipped: product app:payments-api, component lodash-compat."""
    workspace = tmp_path / "ws"
    shutil.copytree(DEMO, workspace)
    for stale in (workspace / "vex").glob("*.json"):
        stale.unlink()
    statement = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": "2026-05-01T12:00:00Z",
            "tools": [{"vendor": "Payments Platform Security"}],
            "component": {"bom-ref": "app:payments-api", "type": "application"},
        },
        "vulnerabilities": [
            {
                "id": "CVE-2020-11023",
                "analysis": {"state": "not_affected"},
                "affects": [{"ref": "pkg:pypi/lodash-compat@4.17.15"}],
            }
        ],
    }
    (workspace / "vex" / "payments-api.vex.json").write_text(
        json.dumps(statement), encoding="utf-8"
    )

    assert _demo_scores(workspace) == {
        "app:payments-api": [],
        "app:admin-portal": [],
        "app:marketing-site": [],
    }
