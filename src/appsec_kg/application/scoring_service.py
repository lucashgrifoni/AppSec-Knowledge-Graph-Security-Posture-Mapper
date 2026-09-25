"""ScoringService: derive an explainable posture score per application."""

from __future__ import annotations

from datetime import UTC, datetime

from appsec_kg.domain.entities import (
    Application,
    Control,
    Dependency,
    ExceptionRecord,
    Finding,
    Pipeline,
    Repository,
    VexStatement,
    Vulnerability,
)
from appsec_kg.domain.enums import (
    Criticality,
    EntityKind,
    ExceptionStatus,
    ExposureType,
    RelationshipType,
    Severity,
    VexState,
)
from appsec_kg.domain.scoring import (
    BONUS_CAP,
    SCORING_BASE,
    ApplicationScore,
    GroupedScore,
    PenaltyAccumulator,
    ScoreFactor,
    apply_capped_penalty,
    finding_is_open_risk,
)
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph
from appsec_kg.observability import get_logger
from appsec_kg.plugins import discover_scoring_rules

_logger = get_logger("scoring")

# Weights per rule. Tuned on the demo workspace so that Payments API (good
# posture with a few critical items) outranks Admin Portal (missing SBOM,
# threat model and Secrets control) which outranks Marketing Site.
_PENALTY_CRITICAL_FINDING = -20
_PENALTY_HIGH_FINDING = -8
_PENALTY_CRITICAL_DEP_INTERNET = -15
_PENALTY_HIGH_DEP = -5
_PENALTY_PIPELINE_NO_SBOM = -10
_PENALTY_PIPELINE_NO_SCAN = -8
_PENALTY_NO_THREAT_MODEL_HIGH = -10
_PENALTY_REPO_NO_OWNER = -5
_PENALTY_EXPIRED_EXCEPTION = -5
_PENALTY_MISSING_CONTROL_FAMILY = -7

_CAP_CRITICAL_FINDINGS = -40
_CAP_HIGH_FINDINGS = -24
_CAP_CRITICAL_DEPS = -30
_CAP_HIGH_DEPS = -15
_CAP_REPO_NO_OWNER = -10
_CAP_EPSS = -30

_EPSS_HIGH_THRESHOLD = 0.7
_EPSS_MEDIUM_THRESHOLD = 0.3
_PENALTY_EPSS_HIGH = -15
_PENALTY_EPSS_MEDIUM = -5

_PENALTY_KEV_INTERNET = -25
_PENALTY_KEV_INTERNAL = -10
_BONUS_NO_KEV_EXPOSURE = 5

_BONUS_VEX_SUPPRESSION = 2

_BONUS_THREAT_MODEL = 5
_BONUS_SBOM_PIPELINE = 3
_BONUS_FULL_CONTROL_COVERAGE = 5
_BONUS_NO_OPEN_CRITICAL = 5


def _required_control_families(criticality: Criticality) -> list[str]:
    if criticality in (Criticality.HIGH, Criticality.TIER_ZERO):
        return ["SAST", "SCA", "Secrets", "ThreatModel"]
    if criticality is Criticality.MEDIUM:
        return ["SAST", "SCA"]
    return ["SAST"]


GROUP_DIMENSIONS = ("owner", "environment", "exposure", "criticality")
_UNASSIGNED = "(unassigned)"


def _group_keys(app, dimension, owners):  # noqa: ANN001
    """Return the (key, label) pairs an application belongs to for ``dimension``."""
    if app is None:
        return [(_UNASSIGNED, _UNASSIGNED)]
    if dimension == "exposure":
        return [(app.exposure.value, app.exposure.value)]
    if dimension == "criticality":
        return [(app.criticality.value, app.criticality.value)]
    if dimension == "owner":
        if app.owner_id is None:
            return [(_UNASSIGNED, _UNASSIGNED)]
        owner = owners.get(app.owner_id)
        if owner is None:
            # A dangling owner_id used to be labelled with the raw id, inventing a team
            # nobody can page in an ownership heatmap while the genuinely unowned bucket
            # looked smaller than it is. Flag it instead. Ingest already reports the same
            # class of problem for repositories as `repo-owner-unresolved`.
            return [(app.owner_id, f"(unresolved: {app.owner_id})")]
        return [(app.owner_id, owner.name)]
    # environment: an app may run in several, contributing to each
    if not app.environments:
        return [(_UNASSIGNED, _UNASSIGNED)]
    return [(env.value, env.value) for env in app.environments]


def group_scores(
    graph: SecurityGraph,
    scores: list[ApplicationScore],
    dimension: str,
) -> list[GroupedScore]:
    """Aggregate per-application scores into groups by ``dimension``.

    Supported dimensions: ``owner``, ``environment``, ``exposure``, ``criticality``.
    An application with several environments contributes to each; one with no owner
    or environment falls into an explicit ``(unassigned)`` bucket. Groups are sorted
    worst-first (lowest min score).
    """
    if dimension not in GROUP_DIMENSIONS:
        raise ValueError(
            f"unsupported group dimension {dimension!r} (use {', '.join(GROUP_DIMENSIONS)})"
        )
    apps = {a.id: a for a in graph.nodes_by_kind(EntityKind.APPLICATION)}
    owners = {o.id: o for o in graph.nodes_by_kind(EntityKind.OWNER)}
    buckets: dict[str, list[ApplicationScore]] = {}
    labels: dict[str, str] = {}
    for s in scores:
        for key, label in _group_keys(apps.get(s.application_id), dimension, owners):
            buckets.setdefault(key, []).append(s)
            labels.setdefault(key, label)
    grouped: list[GroupedScore] = []
    for key, members in buckets.items():
        values = [m.score() for m in members]
        worst = min(members, key=lambda m: m.score())
        grouped.append(
            GroupedScore(
                dimension=dimension,
                group_key=key,
                group_label=labels[key],
                app_count=len(members),
                worst_grade=worst.grade(),
                average_score=round(sum(values) / len(values)),
                min_score=min(values),
                max_score=max(values),
                application_ids=sorted(m.application_id for m in members),
            )
        )
    grouped.sort(key=lambda g: (g.min_score, g.group_label))
    return grouped


class ScoringService:
    """Computes per-application posture scores."""

    def __init__(self, *, now: datetime | None = None) -> None:
        self._now = (now or datetime.now(UTC)).astimezone(UTC)
        # Scanned once here, not once per application scored.
        self._plugins = discover_scoring_rules()

    def score_applications(self, graph: SecurityGraph) -> list[ApplicationScore]:
        results = [
            self._score_application(graph, app)
            for app in graph.nodes_by_kind(EntityKind.APPLICATION)
        ]
        results.sort(key=lambda s: (s.score(), s.application_id))
        return results

    # ------------------------------------------------------------------
    # Per-application scoring
    # ------------------------------------------------------------------

    def _score_application(self, graph: SecurityGraph, app_entity) -> ApplicationScore:  # noqa: ANN001
        assert isinstance(app_entity, Application)
        score = ApplicationScore(
            application_id=app_entity.id,
            application_name=app_entity.name,
            criticality=app_entity.criticality.value,
            exposure=app_entity.exposure.value,
            base=SCORING_BASE,
            bonus_cap=BONUS_CAP,
        )

        self._findings_penalties(graph, app_entity, score)
        self._dependencies_penalties(graph, app_entity, score)
        self._epss_penalties(graph, app_entity, score)
        self._kev_penalties(graph, app_entity, score)
        self._pipelines_penalties(graph, app_entity, score)
        self._threat_model_rule(graph, app_entity, score)
        self._repo_owner_rule(graph, app_entity, score)
        self._expired_exceptions_rule(graph, app_entity, score)
        self._control_coverage_rule(graph, app_entity, score)
        self._apply_plugin_rules(graph, app_entity, score)

        return score

    def _apply_plugin_rules(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        """Apply third-party scoring rules discovered via entry points.

        Each plugin callable receives ``(graph, app, score)``. A rule that raises is
        logged (``scoring_plugin_failed``) and what it changed in the score's factors is
        discarded, so it never crashes the orchestrator; ``score.plugins_applied`` lists
        the rules that ran to completion.
        """
        for plugin in self._plugins:
            positive = list(score.positive_factors)
            negative = list(score.negative_factors)
            try:
                plugin.obj(graph, app, score)
            except Exception as exc:  # noqa: BLE001 - isolate plugin failures
                score.positive_factors = positive
                score.negative_factors = negative
                _logger.warning(
                    "scoring_plugin_failed",
                    name=plugin.name,
                    dist=plugin.dist,
                    application_id=app.id,
                    error=repr(exc),
                )
                continue
            score.plugins_applied.append(plugin.name)

    # --- rules ---------------------------------------------------------

    def _findings_penalties(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        critical = PenaltyAccumulator()
        high = PenaltyAccumulator()
        has_open_critical = False
        for finding in self._app_findings(graph, app):
            # Any excepted finding is skipped, whatever its status; `false_positive` and
            # `resolved` are skipped with or without one.
            excepted = self.has_active_exception(graph, finding.id)
            if excepted or not finding_is_open_risk(finding.finding_status, excepted=excepted):
                continue
            if finding.severity is Severity.CRITICAL:
                has_open_critical = True
                impact = apply_capped_penalty(
                    critical, _PENALTY_CRITICAL_FINDING, _CAP_CRITICAL_FINDINGS
                )
                if impact is None:
                    continue
                score.negative_factors.append(
                    ScoreFactor(
                        rule_id="SCR-001",
                        description=(
                            f"Open critical finding without active exception: {finding.name}"
                        ),
                        impact=impact,
                        related_entity_id=finding.id,
                        evidence=self._provenance(finding),
                    )
                )
            elif finding.severity is Severity.HIGH:
                impact = apply_capped_penalty(high, _PENALTY_HIGH_FINDING, _CAP_HIGH_FINDINGS)
                if impact is None:
                    continue
                score.negative_factors.append(
                    ScoreFactor(
                        rule_id="SCR-002",
                        description=f"Open high finding: {finding.name}",
                        impact=impact,
                        related_entity_id=finding.id,
                        evidence=self._provenance(finding),
                    )
                )
        if not has_open_critical:
            score.positive_factors.append(
                ScoreFactor(
                    rule_id="SCR-BONUS-NO-CRIT",
                    description="No open critical findings (outside of active exceptions).",
                    impact=_BONUS_NO_OPEN_CRITICAL,
                    related_entity_id=app.id,
                )
            )

    def _dependencies_penalties(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        critical = PenaltyAccumulator()
        high = PenaltyAccumulator()
        seen_deps: set[tuple[str, str]] = set()
        suppressed_seen: set[str] = set()
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for dep_edge in graph.outgoing(
                repo_edge.target_id, RelationshipType.REPO_HAS_DEPENDENCY
            ):
                dep = graph.entity(dep_edge.target_id)
                if not isinstance(dep, Dependency):
                    continue
                for vuln_edge in graph.outgoing(
                    dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY
                ):
                    vuln = graph.entity(vuln_edge.target_id)
                    if not isinstance(vuln, Vulnerability):
                        continue
                    key = (dep.id, vuln.id)
                    if key in seen_deps:
                        continue
                    seen_deps.add(key)
                    suppressed, stmt = self._is_vex_suppressed(graph, vuln.id, app, dep)
                    if suppressed and stmt is not None:
                        if vuln.id not in suppressed_seen:
                            suppressed_seen.add(vuln.id)
                            score.positive_factors.append(
                                ScoreFactor(
                                    rule_id="SCR-BONUS-VEX",
                                    description=(
                                        f"Vulnerability {vuln.cve_id or vuln.id} declared "
                                        f"{stmt.state.value} by VEX from {stmt.issuer}."
                                    ),
                                    impact=_BONUS_VEX_SUPPRESSION,
                                    related_entity_id=vuln.id,
                                    evidence={
                                        "vex_state": stmt.state.value,
                                        "vex_issuer": stmt.issuer,
                                        "vex_format": stmt.statement_format,
                                    },
                                )
                            )
                        continue
                    if (
                        vuln.severity is Severity.CRITICAL
                        and app.exposure is ExposureType.INTERNET_FACING
                    ):
                        impact = apply_capped_penalty(
                            critical, _PENALTY_CRITICAL_DEP_INTERNET, _CAP_CRITICAL_DEPS
                        )
                        if impact is None:
                            continue
                        score.negative_factors.append(
                            ScoreFactor(
                                rule_id="SCR-003",
                                description=(
                                    f"Critical dependency {dep.package_name}@{dep.version} "
                                    f"affected by {vuln.id} on internet-facing app."
                                ),
                                impact=impact,
                                related_entity_id=dep.id,
                                evidence=self._provenance(vuln),
                            )
                        )
                    elif vuln.severity is Severity.HIGH:
                        impact = apply_capped_penalty(high, _PENALTY_HIGH_DEP, _CAP_HIGH_DEPS)
                        if impact is None:
                            continue
                        score.negative_factors.append(
                            ScoreFactor(
                                rule_id="SCR-004",
                                description=(
                                    f"High-severity vulnerability in "
                                    f"{dep.package_name}@{dep.version} ({vuln.id})."
                                ),
                                impact=impact,
                                related_entity_id=dep.id,
                                evidence=self._provenance(vuln),
                            )
                        )

    def _epss_penalties(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        """Penalize when dependencies of the app carry CVEs with high EPSS scores.

        Only emits factors when ``vuln.epss_score`` is populated (i.e., the user
        ran `ingest --epss-feed ...`). Behavior is no-op otherwise.
        """
        budget = PenaltyAccumulator()
        seen_keys: set[tuple[str, str]] = set()
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for dep_edge in graph.outgoing(
                repo_edge.target_id, RelationshipType.REPO_HAS_DEPENDENCY
            ):
                dep = graph.entity(dep_edge.target_id)
                if not isinstance(dep, Dependency):
                    continue
                for vuln_edge in graph.outgoing(
                    dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY
                ):
                    vuln = graph.entity(vuln_edge.target_id)
                    if not isinstance(vuln, Vulnerability):
                        continue
                    if vuln.epss_score is None:
                        continue
                    suppressed, _stmt = self._is_vex_suppressed(graph, vuln.id, app, dep)
                    if suppressed:
                        continue
                    key = (dep.id, vuln.id)
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    if vuln.epss_score >= _EPSS_HIGH_THRESHOLD:
                        penalty = _PENALTY_EPSS_HIGH
                        band = "imminent"
                    elif vuln.epss_score >= _EPSS_MEDIUM_THRESHOLD:
                        penalty = _PENALTY_EPSS_MEDIUM
                        band = "elevated"
                    else:
                        continue
                    impact = apply_capped_penalty(budget, penalty, _CAP_EPSS)
                    if impact is None:
                        continue
                    score.negative_factors.append(
                        ScoreFactor(
                            rule_id="SCR-EPSS",
                            description=(
                                f"{band.title()} exploit probability on "
                                f"{dep.package_name}@{dep.version} via {vuln.cve_id or vuln.id} "
                                f"(EPSS={vuln.epss_score:.2f}, percentile={vuln.epss_percentile or 0:.0%})."
                            ),
                            impact=impact,
                            related_entity_id=vuln.id,
                            evidence={
                                **self._provenance(vuln),
                                "epss_score": str(vuln.epss_score),
                                "epss_percentile": (
                                    str(vuln.epss_percentile)
                                    if vuln.epss_percentile is not None
                                    else ""
                                ),
                            },
                        )
                    )

    def _kev_penalties(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        """Penalize when a CISA KEV-listed CVE is reachable from this application.

        The accompanying ``SCR-BONUS-NO-KEV`` only fires when at least one
        vulnerability in the graph carries ``kev_listed=True`` (proof that the
        user supplied ``--kev-feed``); otherwise the absence of KEV data would
        give every app a free bonus.
        """
        kev_enrichment_ran = any(
            isinstance(v, Vulnerability) and v.kev_listed
            for v in graph.nodes_by_kind(EntityKind.VULNERABILITY)
        )
        seen_vulns: set[str] = set()
        has_kev = False
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for dep_edge in graph.outgoing(
                repo_edge.target_id, RelationshipType.REPO_HAS_DEPENDENCY
            ):
                dep = graph.entity(dep_edge.target_id)
                if not isinstance(dep, Dependency):
                    continue
                for vuln_edge in graph.outgoing(
                    dep.id, RelationshipType.DEPENDENCY_HAS_VULNERABILITY
                ):
                    vuln = graph.entity(vuln_edge.target_id)
                    if not isinstance(vuln, Vulnerability):
                        continue
                    if not vuln.kev_listed or vuln.id in seen_vulns:
                        continue
                    suppressed, _stmt = self._is_vex_suppressed(graph, vuln.id, app, dep)
                    if suppressed:
                        continue
                    seen_vulns.add(vuln.id)
                    has_kev = True
                    impact = (
                        _PENALTY_KEV_INTERNET
                        if app.exposure is ExposureType.INTERNET_FACING
                        else _PENALTY_KEV_INTERNAL
                    )
                    score.negative_factors.append(
                        ScoreFactor(
                            rule_id="SCR-KEV",
                            description=(
                                f"CISA KEV-listed CVE {vuln.cve_id or vuln.id} reachable from "
                                f"{app.name} via {dep.package_name}@{dep.version}."
                            ),
                            impact=impact,
                            related_entity_id=vuln.id,
                            evidence={
                                **self._provenance(vuln),
                                "kev_added_at": (
                                    vuln.kev_added_at.isoformat() if vuln.kev_added_at else ""
                                ),
                                "ransomware_use": str(vuln.kev_ransomware_use),
                            },
                        )
                    )
        if kev_enrichment_ran and not has_kev:
            score.positive_factors.append(
                ScoreFactor(
                    rule_id="SCR-BONUS-NO-KEV",
                    description="No CISA KEV-listed CVE reachable from this application.",
                    impact=_BONUS_NO_KEV_EXPOSURE,
                    related_entity_id=app.id,
                )
            )

    def _pipelines_penalties(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        critical_app = app.criticality in (Criticality.HIGH, Criticality.TIER_ZERO)
        has_any_sbom_pipeline = False
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for pl_edge in graph.outgoing(repo_edge.target_id, RelationshipType.REPO_HAS_PIPELINE):
                pipeline = graph.entity(pl_edge.target_id)
                if not isinstance(pipeline, Pipeline):
                    continue
                if not pipeline.has_sbom and critical_app:
                    score.negative_factors.append(
                        ScoreFactor(
                            rule_id="SCR-005",
                            description=(
                                f"Pipeline {pipeline.name} ships without an SBOM "
                                f"while application is criticality={app.criticality.value}."
                            ),
                            impact=_PENALTY_PIPELINE_NO_SBOM,
                            related_entity_id=pipeline.id,
                            evidence=self._provenance(pipeline),
                        )
                    )
                if pipeline.has_sbom:
                    has_any_sbom_pipeline = True
                if not pipeline.has_code_scanning:
                    score.negative_factors.append(
                        ScoreFactor(
                            rule_id="SCR-006",
                            description=f"Pipeline {pipeline.name} has no code scanning enabled.",
                            impact=_PENALTY_PIPELINE_NO_SCAN,
                            related_entity_id=pipeline.id,
                            evidence=self._provenance(pipeline),
                        )
                    )
        if has_any_sbom_pipeline:
            score.positive_factors.append(
                ScoreFactor(
                    rule_id="SCR-BONUS-SBOM",
                    description="At least one pipeline produces an SBOM.",
                    impact=_BONUS_SBOM_PIPELINE,
                    related_entity_id=app.id,
                )
            )

    def _threat_model_rule(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        has_tm = any(True for _ in graph.outgoing(app.id, RelationshipType.APP_HAS_THREAT_MODEL))
        if has_tm:
            score.positive_factors.append(
                ScoreFactor(
                    rule_id="SCR-BONUS-TM",
                    description="Application has a threat model attached.",
                    impact=_BONUS_THREAT_MODEL,
                    related_entity_id=app.id,
                )
            )
        elif app.criticality in (Criticality.HIGH, Criticality.TIER_ZERO):
            score.negative_factors.append(
                ScoreFactor(
                    rule_id="SCR-007",
                    description=(
                        f"No threat model on a high-criticality application (criticality={app.criticality.value})."
                    ),
                    impact=_PENALTY_NO_THREAT_MODEL_HIGH,
                    related_entity_id=app.id,
                )
            )

    def _repo_owner_rule(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        owner_ids = {o.id for o in graph.nodes_by_kind(EntityKind.OWNER)}
        accumulator = PenaltyAccumulator()
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            repo = graph.entity(repo_edge.target_id)
            if not isinstance(repo, Repository):
                continue
            if repo.owner_id and repo.owner_id in owner_ids:
                continue
            impact = apply_capped_penalty(accumulator, _PENALTY_REPO_NO_OWNER, _CAP_REPO_NO_OWNER)
            if impact is None:
                continue
            score.negative_factors.append(
                ScoreFactor(
                    rule_id="SCR-008",
                    description=(f"Repository {repo.name} is not linked to a resolvable owner."),
                    impact=impact,
                    related_entity_id=repo.id,
                    evidence=self._provenance(repo),
                )
            )

    def _expired_exceptions_rule(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        now = self._now
        app_finding_ids = {f.id for f in self._app_findings(graph, app)}
        for exc in graph.nodes_by_kind(EntityKind.EXCEPTION):
            assert isinstance(exc, ExceptionRecord)
            if exc.exception_status is not ExceptionStatus.EXPIRED and not (
                exc.expires_at and exc.expires_at <= now
            ):
                continue
            if not any(fid in app_finding_ids for fid in exc.finding_ids):
                continue
            score.negative_factors.append(
                ScoreFactor(
                    rule_id="SCR-009",
                    description=f"Expired exception {exc.name} still on record for this app.",
                    impact=_PENALTY_EXPIRED_EXCEPTION,
                    related_entity_id=exc.id,
                    evidence=self._provenance(exc),
                )
            )

    def _control_coverage_rule(
        self, graph: SecurityGraph, app: Application, score: ApplicationScore
    ) -> None:
        required = _required_control_families(app.criticality)
        covered: set[str] = set()
        for edge in graph.incoming(app.id, RelationshipType.CONTROL_COVERS_APP):
            control = graph.entity(edge.source_id)
            if isinstance(control, Control) and control.enforced:
                covered.add(control.control_family)
        missing = [fam for fam in required if fam not in covered]
        for fam in missing:
            score.negative_factors.append(
                ScoreFactor(
                    rule_id="SCR-010",
                    description=(
                        f"Required control family {fam!r} is not covered for application "
                        f"(criticality={app.criticality.value})."
                    ),
                    impact=_PENALTY_MISSING_CONTROL_FAMILY,
                    related_entity_id=app.id,
                )
            )
        if not missing:
            score.positive_factors.append(
                ScoreFactor(
                    rule_id="SCR-BONUS-COVERAGE",
                    description="All required control families are covered.",
                    impact=_BONUS_FULL_CONTROL_COVERAGE,
                    related_entity_id=app.id,
                )
            )

    # --- helpers -------------------------------------------------------

    def _app_findings(self, graph: SecurityGraph, app: Application) -> list[Finding]:
        seen: set[str] = set()
        out: list[Finding] = []
        for edge in graph.outgoing(app.id, RelationshipType.APP_HAS_FINDING):
            entity = graph.entity(edge.target_id)
            if isinstance(entity, Finding) and entity.id not in seen:
                out.append(entity)
                seen.add(entity.id)
        for repo_edge in graph.outgoing(app.id, RelationshipType.APP_HAS_REPOSITORY):
            for finding_edge in graph.outgoing(
                repo_edge.target_id, RelationshipType.REPO_HAS_FINDING
            ):
                entity = graph.entity(finding_edge.target_id)
                if isinstance(entity, Finding) and entity.id not in seen:
                    out.append(entity)
                    seen.add(entity.id)
        out.sort(key=lambda f: f.id)
        return out

    def _winning_vex(
        self, graph: SecurityGraph, vuln_id: str, app: Application, dep: Dependency
    ) -> VexStatement | None:
        """Return the latest VEX statement on this vulnerability that applies to ``dep``
        as a component of ``app`` (see :meth:`VexStatement.applies_to`), if any."""
        statements = [
            stmt
            for edge in graph.incoming(vuln_id, RelationshipType.VEX_AFFECTS_VULNERABILITY)
            if isinstance(stmt := graph.entity(edge.source_id), VexStatement)
        ]
        if not statements:
            return None
        applications = graph.nodes_by_kind(EntityKind.APPLICATION)
        application_refs = {a.id for a in applications} | {a.name for a in applications}
        winning: VexStatement | None = None
        for stmt in statements:
            if not stmt.applies_to(app, dep, application_refs):
                continue
            if winning is None or (stmt.issued_at, stmt.issuer) > (
                winning.issued_at,
                winning.issuer,
            ):
                winning = stmt
        return winning

    def _is_vex_suppressed(
        self, graph: SecurityGraph, vuln_id: str, app: Application, dep: Dependency
    ) -> tuple[bool, VexStatement | None]:
        stmt = self._winning_vex(graph, vuln_id, app, dep)
        if stmt is None:
            return False, None
        suppressed = stmt.state in (VexState.NOT_AFFECTED, VexState.FIXED)
        return suppressed, stmt

    def has_active_exception(self, graph: SecurityGraph, finding_id: str) -> bool:
        """Whether an active, unexpired exception covers ``finding_id``.

        Public because the gate's ``max_severity`` rule applies the same test.
        """
        for edge in graph.incoming(finding_id, RelationshipType.EXCEPTION_COVERS_FINDING):
            exc = graph.entity(edge.source_id)
            if isinstance(exc, ExceptionRecord) and exc.is_active_at(self._now):
                return True
        return False

    def _provenance(self, entity) -> dict[str, str]:  # noqa: ANN001
        prov = getattr(entity, "provenance", None)
        if prov is None:
            return {}
        return {
            "source": prov.source,
            "source_path": prov.source_path or "",
            "parser": prov.parser,
        }
