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

A statement that names no product, or names only its own component as a supplier VEX does,
still applies wherever the vulnerability is (restricted to its component, if any). One that
names a product no catalogued application matches applies nowhere. Ingest warns
`vex-statement-unscoped` about both. Among the statements that apply, the latest still wins,
and ingest links the latest per scope, not per vulnerability.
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
from appsec_kg.application.query_service import QueryService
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
    pytest.param(LIB, LIB, ({DEP_OTHER}, True), ({DEP_OTHER}, True), id="supplier-vex"),
    pytest.param("app:unknown", None, (BOTH, False), (BOTH, False), id="uncatalogued-product"),
    pytest.param(
        "app:unknown", LIB, (BOTH, False), (BOTH, False), id="uncatalogued-product-and-component"
    ),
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
        pytest.param(LIB, LIB, True, id="supplier-vex"),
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


@pytest.mark.parametrize("state", [VexState.NOT_AFFECTED, VexState.AFFECTED])
def test_ingest_warns_that_a_statement_about_an_uncatalogued_product_applies_nowhere(
    state: VexState,
) -> None:
    """Even an `affected` statement is worth the warning: it overrides nothing either."""
    bundle = _bundle(_statement(product="app:unknown", state=state))

    [issue] = [i for i in bundle.issues if i.code == "vex-statement-unscoped"]
    assert issue.entity_id == "vex:1"
    assert "'app:unknown'" in issue.message
    assert "applies to no application" in issue.message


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


# (statements, the vex_id of each row)
SUPPRESSED_ROWS = [
    pytest.param([_statement(product="app:a", target=LIB)], ["vex:1"], id="clears-one-dependency"),
    pytest.param([_statement()], ["vex:1"], id="clears-everywhere-listed-once"),
    pytest.param(
        [_statement("vex:a", product="app:a"), _statement("vex:b", product="app:b")],
        ["vex:a", "vex:b"],
        id="two-products",
    ),
    pytest.param(
        [
            _statement(
                "vex:old", product="app:a", target=LIB, issued_at=datetime(2026, 1, 1, tzinfo=UTC)
            ),
            _statement(
                "vex:new",
                product="app:a",
                state=VexState.AFFECTED,
                issued_at=datetime(2026, 2, 1, tzinfo=UTC),
            ),
        ],
        [],
        id="superseded-in-its-product",
    ),
    pytest.param(
        [_statement(product="app:a", target="pkg:npm/absent@9")], [], id="component-absent"
    ),
    pytest.param([_statement(product="app:unknown")], [], id="uncatalogued-product"),
    pytest.param([_statement(state=VexState.AFFECTED)], [], id="affected"),
]


@pytest.mark.parametrize(("statements", "listed"), SUPPRESSED_ROWS)
def test_vex_suppressed_vulnerabilities_lists_a_statement_only_where_it_clears(
    statements: list[VexStatement], listed: list[str]
) -> None:
    """Ingest links more than one statement per vulnerability, so being linked is not enough:
    a row needs the statement to be the latest that applies to a dependency of some
    application, and to clear it there, as the scorer decides."""
    graph = GraphService().build(_bundle(*statements))

    rows = QueryService().run(graph, "vex-suppressed-vulnerabilities").rows

    assert [r["vex_id"] for r in rows] == listed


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


# --------------------------------------------------------------------------- VEX files

LODASH_CVE = "CVE-2022-98765"
LODASH = "pkg:pypi/lodash-compat@4.17.15"
JQUERY_CVE = "CVE-2020-11023"
JQUERY = "pkg:npm/jquery@3.5.0"
MARKETING = {"bom-ref": "app:marketing-site", "type": "application", "name": "marketing-site"}
PAYMENTS = {"bom-ref": "app:payments-api", "type": "application", "name": "payments-api"}


def _cdx_vex(
    cve: str,
    ref: str,
    *,
    component: dict | None,
    vendor: str,
    timestamp: str = "2026-05-01T00:00:00Z",
    state: str = "not_affected",
) -> dict:
    metadata: dict = {"timestamp": timestamp, "tools": [{"vendor": vendor}]}
    if component is not None:
        metadata["component"] = component
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "vulnerabilities": [{"id": cve, "analysis": {"state": state}, "affects": [{"ref": ref}]}],
    }


def _demo_with_vex(
    tmp_path: Path, documents: dict[str, dict], *, jquery_in_payments: bool = False
) -> Path:
    """The demo workspace with `documents` as its only VEX files."""
    workspace = tmp_path / "ws"
    shutil.copytree(DEMO, workspace)
    for stale in (workspace / "vex").glob("*.json"):
        stale.unlink()
    for name, document in documents.items():
        (workspace / "vex" / name).write_text(json.dumps(document), encoding="utf-8")
    if jquery_in_payments:
        sbom_path = workspace / "sbom" / "payments-api.cyclonedx.json"
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        sbom["components"].append(
            {"bom-ref": JQUERY, "type": "library", "name": "jquery", "version": "3.5.0"}
            | {"purl": JQUERY}
        )
        sbom_path.write_text(json.dumps(sbom), encoding="utf-8")
    return workspace


def _cleared(bundle: ParsedBundle, cve: str) -> dict[str, tuple[bool, bool]]:
    """Per application: whether `cve` earned `SCR-BONUS-VEX`, and whether it was charged."""
    graph = GraphService().build(bundle)
    outcome: dict[str, tuple[bool, bool]] = {}
    for score in ScoringService(now=NOW).score_applications(graph):
        bonus = any(
            f.rule_id == "SCR-BONUS-VEX" and cve in f.description for f in score.positive_factors
        )
        charged = any(
            f.rule_id in ("SCR-003", "SCR-004") and cve in f.description
            for f in score.negative_factors
        )
        outcome[score.application_id] = (bonus, charged)
    return outcome


def _vex_issues(bundle: ParsedBundle) -> list[tuple[str, str | None]]:
    return [(i.code, i.entity_id) for i in bundle.issues if i.code.startswith("vex-")]


def test_two_product_vex_files_on_one_cve_each_clear_their_own_product(tmp_path: Path) -> None:
    """Both files list the CVE first: their statements shared the id
    `vex:cdx:CVE-2022-98765:0`, the graph kept the Marketing one, and the Payments API stayed
    charged with no warning."""
    workspace = _demo_with_vex(
        tmp_path,
        {
            "marketing-site.vex.json": _cdx_vex(
                LODASH_CVE, LODASH, component=MARKETING, vendor="Marketing Team"
            ),
            "payments-api.vex.json": _cdx_vex(
                LODASH_CVE, LODASH, component=PAYMENTS, vendor="Payments Team"
            ),
        },
    )
    bundle = IngestService(now=NOW).ingest(workspace)

    assert sorted(s.id for s in bundle.vex_statements) == [
        "vex:cdx:marketing-site.vex.json:CVE-2022-98765:0",
        "vex:cdx:payments-api.vex.json:CVE-2022-98765:0",
    ]
    assert _vex_issues(bundle) == []
    assert _cleared(bundle, LODASH_CVE) == {
        "app:payments-api": (True, False),
        "app:admin-portal": (False, False),
        "app:marketing-site": (True, False),
    }


def test_a_newer_product_file_overrides_an_older_unscoped_file(tmp_path: Path) -> None:
    """With the shared id, the graph kept the older unscoped `not_affected` and dropped the
    Payments API's newer `affected`, so the CVE stayed cleared there (fail-open)."""
    workspace = _demo_with_vex(
        tmp_path,
        {
            "a-vendor.vex.json": _cdx_vex(
                LODASH_CVE,
                LODASH,
                component=None,
                vendor="Vendor",
                timestamp="2026-04-01T00:00:00Z",
            ),
            "payments-api.vex.json": _cdx_vex(
                LODASH_CVE,
                LODASH,
                component=PAYMENTS,
                vendor="Payments Team",
                timestamp="2026-06-01T00:00:00Z",
                state="affected",
            ),
        },
    )
    bundle = IngestService(now=NOW).ingest(workspace)

    assert _vex_issues(bundle) == [
        ("vex-statement-unscoped", "vex:cdx:a-vendor.vex.json:CVE-2022-98765:0")
    ]
    assert _cleared(bundle, LODASH_CVE) == {
        "app:payments-api": (False, True),
        "app:admin-portal": (False, False),
        "app:marketing-site": (True, False),
    }


def test_a_repeated_openvex_statement_id_is_reported_and_ingested_once(tmp_path: Path) -> None:
    """An OpenVEX `@id` is the author's and is kept, so two statements can still share one."""

    def openvex(status: str) -> dict:
        return {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "author": "Vendor",
            "timestamp": "2026-05-01T00:00:00Z",
            "statements": [
                {
                    "@id": "https://example.com/vex/lodash",
                    "vulnerability": {"name": LODASH_CVE},
                    "status": status,
                    "products": [{"@id": LODASH}],
                }
            ],
        }

    workspace = _demo_with_vex(
        tmp_path,
        {"a.openvex.json": openvex("affected"), "b.openvex.json": openvex("not_affected")},
    )
    bundle = IngestService(now=NOW).ingest(workspace)

    [statement] = bundle.vex_statements
    assert statement.provenance.source_path == "vex/a.openvex.json"
    assert statement.state is VexState.AFFECTED
    assert _vex_issues(bundle) == [("vex-duplicate-id", "https://example.com/vex/lodash")]


@pytest.mark.parametrize(
    ("component", "cleared_in"),
    [
        pytest.param(MARKETING, {"app:marketing-site"}, id="catalogued-bom-ref"),
        pytest.param(
            {"bom-ref": "pkg:npm/marketing-site@3.1.0", "type": "application"},
            set(),
            id="purl-bom-ref",
        ),
        pytest.param({"type": "application", "name": "marketing-site"}, set(), id="name-only"),
        pytest.param({"bom-ref": "App:Marketing-Site", "type": "application"}, set(), id="case"),
        pytest.param({"bom-ref": "app:marketing-sitee", "type": "application"}, set(), id="typo"),
    ],
)
def test_a_statement_about_an_uncatalogued_product_clears_no_application(
    tmp_path: Path, component: dict, cleared_in: set[str]
) -> None:
    """The Payments API also ships jquery. The product only failed to match the catalog, and
    the Marketing statement used to clear the CVE in the Payments API too."""
    workspace = _demo_with_vex(
        tmp_path,
        {
            "marketing-site.vex.json": _cdx_vex(
                JQUERY_CVE, JQUERY, component=component, vendor="Marketing Team"
            )
        },
        jquery_in_payments=True,
    )
    bundle = IngestService(now=NOW).ingest(workspace)

    outcome = _cleared(bundle, JQUERY_CVE)
    assert {app for app, (bonus, _charged) in outcome.items() if bonus} == cleared_in
    unscoped = [code for code, _ in _vex_issues(bundle) if code == "vex-statement-unscoped"]
    assert len(unscoped) == (0 if cleared_in else 1)
