"""GateService: enforce a policy file against a ``graph.json`` for CI gating."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml
from pydantic import ValidationError as PydanticValidationError

from appsec_kg import __version__
from appsec_kg.application.query_service import QueryService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.application.workspace_loader import NO_FINDINGS_SOURCES
from appsec_kg.domain.entities import Control, Finding
from appsec_kg.domain.enums import EntityKind, FindingStatus
from appsec_kg.domain.gate_policy import GatePolicy, GateRule
from appsec_kg.errors import (
    AppSecKgError,
    GateError,
    GateNotEvaluatedError,
    ParseError,
    UnknownQueryError,
)
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph
from appsec_kg.infrastructure.parsers._common import (
    input_errors_as_parse_error,
    read_input_text,
    reject_unpaired_surrogates,
    safe_load_yaml,
    short_repr,
)

_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True)
class RuleResult:
    name: str
    rule_type: str
    passed: bool
    detail: str
    evidence: dict[str, Any] = field(default_factory=dict)


@dataclass
class GateResult:
    passed: bool
    rules: list[RuleResult] = field(default_factory=list)
    policy_version: str = "1.0"
    on_pass_message: str = ""
    on_fail_message: str = ""

    @property
    def violations(self) -> list[RuleResult]:
        return [r for r in self.rules if not r.passed]

    @property
    def passes(self) -> list[RuleResult]:
        return [r for r in self.rules if r.passed]

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "policy_version": self.policy_version,
            "rules": [
                {
                    "name": r.name,
                    "type": r.rule_type,
                    "passed": r.passed,
                    "detail": r.detail,
                    "evidence": r.evidence,
                }
                for r in self.rules
            ],
            "message": self.on_pass_message if self.passed else self.on_fail_message,
        }

    def to_markdown(self) -> str:
        verdict = "PASS" if self.passed else "FAIL"
        lines = [f"# appsec-kg gate result: {verdict}", ""]
        message = self.on_pass_message if self.passed else self.on_fail_message
        if message:
            lines.extend([message, ""])
        if self.violations:
            lines.append(f"## Violations ({len(self.violations)})")
            lines.append("")
            lines.append("| Rule | Type | Detail |")
            lines.append("| --- | --- | --- |")
            for r in self.violations:
                lines.append(f"| {r.name} | {r.rule_type} | {r.detail} |")
            lines.append("")
        if self.passes:
            lines.append(f"## Passes ({len(self.passes)})")
            lines.append("")
            for r in self.passes:
                lines.append(f"- {r.name}: {r.detail}")
            lines.append("")
        return "\n".join(lines) + "\n"

    def to_sarif(self, policy_path: str | Path, rule_lines: Sequence[int] = ()) -> dict[str, Any]:
        """Render the violations as SARIF 2.1.0, one result per violated rule.

        GitHub code scanning rejects a result without a location, so every result points
        at the policy file: at the line of its rule when ``rule_lines`` (the 1-based line
        of each rule in policy order, as :func:`policy_rule_lines` returns) has it, else
        at line 1. ``self.rules`` is in policy order, as :meth:`GateService.evaluate`
        builds it.
        """
        uri = _artifact_uri(Path(policy_path))
        results = []
        for index, r in enumerate(self.rules):
            if r.passed:
                continue
            line = rule_lines[index] if index < len(rule_lines) else 1
            results.append(
                {
                    "ruleId": r.name,
                    "level": "error",
                    "message": {"text": r.detail},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": line},
                            }
                        }
                    ],
                    "properties": {
                        "type": r.rule_type,
                        **{k: str(v) for k, v in r.evidence.items()},
                    },
                }
            )
        return {
            "version": "2.1.0",
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "appsec-kg gate",
                            "version": __version__,
                            "informationUri": "https://github.com/lucashgrifoni/AppSec-Knowledge-Graph-Security-Posture-Mapper",
                            "rules": [
                                {
                                    "id": rule.name,
                                    "shortDescription": {"text": rule.detail},
                                    "properties": {"type": rule.rule_type},
                                }
                                for rule in self.violations
                            ],
                        }
                    },
                    "results": results,
                }
            ],
        }


def _artifact_uri(path: Path) -> str:
    """SARIF wants a URI: a relative path stays relative, an absolute one is ``file://``.

    GitHub resolves a relative URI against the repository root, so a policy passed as
    ``--policy policies/gate.yaml`` from the root lands on the right file.
    """
    if path.is_absolute():
        return path.as_uri()
    return quote(path.as_posix())


def policy_rule_lines(path: Path) -> list[int]:
    """The 1-based line of each entry under ``rules:`` in the policy file, in order.

    Empty when the file cannot be read again or has another layout; the SARIF output then
    points at line 1. Composing (not constructing) the YAML builds no values, and
    :func:`load_policy` has already refused the aliases and oversized input.
    """
    try:
        root = yaml.compose(read_input_text(path), Loader=yaml.SafeLoader)
    except (OSError, AppSecKgError, yaml.YAMLError):
        return []
    if not isinstance(root, yaml.MappingNode):
        return []
    for key, value in root.value:
        if key.value == "rules" and isinstance(value, yaml.SequenceNode):
            return [item.start_mark.line + 1 for item in value.value]
    return []


_POLICY_SCHEMA_HINT = (
    "See the `gate` section of docs/CLI_USAGE.md and examples/gate.demo.yaml for the policy schema."
)


def _format_validation_errors(exc: PydanticValidationError) -> str:
    """Render pydantic errors as one readable line each.

    The raw ``exc.errors()`` list is a Python repr of dicts carrying pydantic's internal
    taxonomy and version-pinned URLs - unreadable in a CI log and useless to the person
    fixing the YAML.
    """
    lines = []
    for err in exc.errors():
        loc = ".".join(str(part) for part in err.get("loc", ())) or "<root>"
        message = err.get("msg", "invalid value")
        detail = f"  - {loc}: {message}"
        if "input" in err:
            detail += f" (got {short_repr(err['input'])})"
        lines.append(detail)
    return "\n".join(lines)


def load_policy(path: Path) -> GatePolicy:
    if not path.is_file():
        raise GateError(
            f"gate policy not found: {path}",
            code="GATE_ERROR",
            hint=f"Pass a YAML policy file via --policy. {_POLICY_SCHEMA_HINT}",
        )
    try:
        # PyYAML builds some values with a plain ValueError / KeyError / AttributeError
        # (`2026-02-30`, `!!int abc`, an integer over 4300 digits) and recurses on nesting;
        # the conversion turns those into a ParseError like any workspace YAML.
        with input_errors_as_parse_error(path):
            text = read_input_text(path)
            raw = safe_load_yaml(text) or {}
            reject_unpaired_surrogates(path, text, raw)
    except ParseError as exc:  # over the size limit, not UTF-8, or a value PyYAML cannot build
        raise GateError(str(exc), code="GATE_ERROR", hint=exc.hint) from exc
    except yaml.YAMLError as exc:
        raise GateError(f"{path}: invalid YAML: {exc}", code="GATE_ERROR") from exc
    if not isinstance(raw, dict):
        raise GateError(f"{path}: policy root must be a mapping", code="GATE_ERROR")
    try:
        return GatePolicy.model_validate(raw)
    except PydanticValidationError as exc:
        raise GateError(
            f"{path}: invalid policy:\n{_format_validation_errors(exc)}",
            code="GATE_ERROR",
            hint=_POLICY_SCHEMA_HINT,
        ) from exc


class GateService:
    """Evaluate a :class:`GatePolicy` against an in-memory :class:`SecurityGraph`."""

    def __init__(
        self,
        *,
        query_service: QueryService | None = None,
        scoring_service: ScoringService | None = None,
    ) -> None:
        self._queries = query_service or QueryService()
        self._scoring = scoring_service or ScoringService()

    def evaluate(
        self,
        graph: SecurityGraph,
        policy: GatePolicy,
        *,
        allow_empty: bool = False,
        no_findings_source: bool = False,
    ) -> GateResult:
        """Evaluate ``policy`` against ``graph``.

        Fails closed when there is nothing to evaluate. A graph with no entities (a
        failed artifact download, a wrong workspace path, a partial checkout) or a
        policy with no rules would otherwise satisfy every rule vacuously and exit 0,
        so CI would read "nothing was checked" as "everything passed". The same holds
        per rule: ``min_score`` and ``policy_coverage_min`` measure applications, so on a
        graph with none they raise instead of passing, and ``max_severity`` counts
        findings, so it raises when ``no_findings_source`` says the graph was ingested
        from a workspace with no findings file (see
        :func:`ingested_without_findings_source`). Pass ``allow_empty=True`` to opt into
        the old vacuous-pass behaviour.
        """
        if not allow_empty:
            if not graph.entities:
                raise GateNotEvaluatedError(
                    "the graph contains no entities, so no rule could actually be "
                    "checked - refusing to report PASS.",
                    hint=(
                        "Confirm the graph was produced by a successful `ingest` of the "
                        "intended workspace, or pass --allow-empty-graph if an empty "
                        "graph is expected here."
                    ),
                )
            if not policy.rules:
                raise GateNotEvaluatedError(
                    "the policy defines no rules, so the gate would pass vacuously.",
                    hint=(
                        "Add at least one rule to the policy, or pass --allow-empty-graph "
                        "to accept a vacuous pass."
                    ),
                )

        rule_results: list[RuleResult] = []
        for rule in policy.rules:
            rule_results.append(
                self._evaluate_rule(
                    graph, rule, allow_empty=allow_empty, no_findings_source=no_findings_source
                )
            )
        passed = all(r.passed for r in rule_results)
        return GateResult(
            passed=passed,
            rules=rule_results,
            policy_version=policy.version,
            on_pass_message=policy.on_pass.get("message", ""),
            on_fail_message=policy.on_fail.get("message", ""),
        )

    def _evaluate_rule(
        self, graph: SecurityGraph, rule: GateRule, *, allow_empty: bool, no_findings_source: bool
    ) -> RuleResult:
        if rule.type == "query_max":
            return self._eval_query_max(graph, rule)
        if rule.type == "min_score":
            return self._eval_min_score(graph, rule, allow_empty=allow_empty)
        if rule.type == "max_severity":
            if no_findings_source and not allow_empty:
                raise _no_findings_to_count(rule)
            return self._eval_max_severity(graph, rule)
        if rule.type == "policy_coverage_min":
            return self._eval_policy_coverage_min(graph, rule, allow_empty=allow_empty)
        return RuleResult(
            name=rule.name,
            rule_type=rule.type,
            passed=False,
            detail=f"unsupported rule type {rule.type!r}",
        )

    def _eval_query_max(self, graph: SecurityGraph, rule: GateRule) -> RuleResult:
        if not rule.query:
            raise GateError(
                f"rule {rule.name!r}: type=query_max requires `query`",
                code="GATE_ERROR",
            )
        max_rows = rule.max_rows if rule.max_rows is not None else 0
        try:
            result = self._queries.run(graph, rule.query)
        except UnknownQueryError as exc:
            raise GateError(
                f"rule {rule.name!r}: {exc}",
                code="GATE_ERROR",
                hint="Run `appsec-kg list-queries` to see available queries.",
            ) from exc

        rows = result.rows
        if rule.filter:
            # A key the query does not declare matches no row, so a typo (`severty`) used
            # to count 0 and pass. Values compare as text ignoring case: `Critical` matches
            # `critical`, and a boolean column matches `true` / `false`.
            columns = result.definition.columns
            unknown = [key for key in rule.filter if key not in columns]
            if unknown:
                raise GateError(
                    f"rule {rule.name!r}: filter key {unknown[0]!r} is not a column of "
                    f"query {rule.query!r}",
                    code="GATE_ERROR",
                    hint=f"Columns of {rule.query!r}: {', '.join(columns)}.",
                )
            wanted = {key: value.casefold() for key, value in rule.filter.items()}
            rows = [
                row
                for row in rows
                if all(str(row.get(k)).casefold() == v for k, v in wanted.items())
            ]
        passed = len(rows) <= max_rows
        detail = f"{len(rows)} row(s) in {rule.query!r} (max={max_rows})"
        if rule.filter:
            detail += f" with filter {rule.filter}"
        return RuleResult(
            name=rule.name,
            rule_type=rule.type,
            passed=passed,
            detail=detail,
            evidence={"row_count": len(rows), "max_rows": max_rows},
        )

    def _eval_min_score(
        self, graph: SecurityGraph, rule: GateRule, *, allow_empty: bool
    ) -> RuleResult:
        threshold = rule.threshold if rule.threshold is not None else 0
        scores = self._scoring.score_applications(graph)
        if not scores:
            if not allow_empty:
                raise _no_applications_to_measure(rule)
            return RuleResult(
                name=rule.name,
                rule_type=rule.type,
                passed=True,
                detail=f"no applications scored; threshold={threshold} satisfied vacuously",
            )
        breaches = [s for s in scores if s.score() < threshold]
        passed = not breaches
        if passed:
            detail = f"all {len(scores)} application(s) >= {threshold}"
        else:
            worst = min(breaches, key=lambda s: s.score())
            detail = (
                f"{len(breaches)} application(s) below {threshold}: "
                f"e.g. {worst.application_name} score={worst.score()}"
            )
        return RuleResult(
            name=rule.name,
            rule_type=rule.type,
            passed=passed,
            detail=detail,
            evidence={"threshold": threshold, "breaches": len(breaches)},
        )

    def _eval_max_severity(self, graph: SecurityGraph, rule: GateRule) -> RuleResult:
        if not rule.severity:
            raise GateError(
                f"rule {rule.name!r}: type=max_severity requires `severity`",
                code="GATE_ERROR",
            )
        cap = _SEVERITY_RANK[rule.severity]
        target_status = FindingStatus(rule.finding_status or "open")
        breaches: list[Finding] = []
        # Not counted, with the score's own test: an active, unexpired exception on the
        # finding, as SCR-001/SCR-002 skip it. A VEX statement waives no finding, here or in
        # the score: VEX clears a vulnerability in a component, and a finding stays until it
        # is resolved, marked false_positive, or covered by an exception.
        excepted = 0
        for finding in graph.nodes_by_kind(EntityKind.FINDING):
            if not isinstance(finding, Finding):
                continue
            status = finding.finding_status
            # `accepted_risk` is a claim until an exception records it, so the `open`
            # filter takes it too; the exception test below then leaves it out.
            if status is not target_status and not (
                target_status is FindingStatus.OPEN and status is FindingStatus.ACCEPTED_RISK
            ):
                continue
            if _SEVERITY_RANK[finding.severity.value] <= cap:
                continue
            if self._scoring.has_active_exception(graph, finding.id):
                excepted += 1
            else:
                breaches.append(finding)
        passed = not breaches
        if passed:
            detail = f"no {target_status.value} findings above severity={rule.severity}"
        else:
            sample = breaches[0]
            detail = (
                f"{len(breaches)} finding(s) above severity={rule.severity}; "
                f"e.g. {sample.id} ({sample.severity.value})"
            )
            unrecorded = sum(1 for f in breaches if f.finding_status is FindingStatus.ACCEPTED_RISK)
            if unrecorded:
                detail += f"; {unrecorded} of them accepted_risk with no active exception"
        if excepted:
            detail += f"; not counted: {excepted} under an active exception"
        return RuleResult(
            name=rule.name,
            rule_type=rule.type,
            passed=passed,
            detail=detail,
            evidence={
                "severity_cap": rule.severity,
                "status_filter": target_status.value,
                "breaches": len(breaches),
                "excepted": excepted,
            },
        )

    def _eval_policy_coverage_min(
        self, graph: SecurityGraph, rule: GateRule, *, allow_empty: bool
    ) -> RuleResult:
        if not rule.control_family or rule.min_coverage_pct is None:
            raise GateError(
                f"rule {rule.name!r}: policy_coverage_min requires `control_family` and `min_coverage_pct`",
                code="GATE_ERROR",
            )
        applications = graph.nodes_by_kind(EntityKind.APPLICATION)
        if not applications:
            if not allow_empty:
                raise _no_applications_to_measure(rule)
            return RuleResult(
                name=rule.name,
                rule_type=rule.type,
                passed=True,
                detail="no applications in graph; coverage satisfied vacuously",
            )
        target_family = rule.control_family.lower()
        covered = 0
        for app in applications:
            for control in graph.nodes_by_kind(EntityKind.CONTROL):
                if not isinstance(control, Control):
                    continue
                if (
                    control.enforced
                    and control.control_family.lower() == target_family
                    and app.id in control.covers_application_ids
                ):
                    covered += 1
                    break
        # Compared exactly, in integers: rounding first made 199 of 200 read as 100%. The
        # percentage shown is rounded down, so it never reads as meeting a minimum it misses.
        passed = covered * 100 >= rule.min_coverage_pct * len(applications)
        pct = covered * 100 // len(applications)
        detail = (
            f"{rule.control_family!r} control coverage = {pct}% "
            f"({covered}/{len(applications)} apps, min={rule.min_coverage_pct}%)"
        )
        return RuleResult(
            name=rule.name,
            rule_type=rule.type,
            passed=passed,
            detail=detail,
            evidence={"coverage_pct": pct, "min_pct": rule.min_coverage_pct},
        )


def _no_applications_to_measure(rule: GateRule) -> GateNotEvaluatedError:
    """A per-application rule on a graph with no Application node has measured nothing."""
    return GateNotEvaluatedError(
        f"rule {rule.name!r} ({rule.type}) measures applications and the graph contains "
        "none, so it could not be checked - refusing to report PASS.",
        hint=(
            "Confirm catalog/applications.yaml was present when the graph was ingested "
            "(`appsec-kg validate` warns when it is missing), or pass --allow-empty-graph "
            "to accept a vacuous pass."
        ),
    )


def _no_findings_to_count(rule: GateRule) -> GateNotEvaluatedError:
    """Zero findings from no findings file is not a clean scan: nothing was counted."""
    return GateNotEvaluatedError(
        f"rule {rule.name!r} ({rule.type}) counts findings and the graph was ingested from a "
        "workspace with no findings file, so it could not be checked - refusing to report PASS.",
        hint=(
            "Confirm the scanner output reached findings/ before `ingest` (`appsec-kg validate` "
            "reports it as no-findings-sources), or pass --allow-empty-graph if the workspace "
            "has no findings file on purpose."
        ),
    )


def ingested_without_findings_source(metadata: object) -> bool:
    """Whether a graph.json's ``metadata`` records the ``no-findings-sources`` warning.

    ``ingest`` writes the warning when the workspace held no findings file at all. The
    metadata comes from an input file, so any other shape reads as "no warning".
    """
    if not isinstance(metadata, dict):
        return False
    issues = metadata.get("issues")
    if not isinstance(issues, list):
        return False
    return any(
        isinstance(issue, dict) and issue.get("code") == NO_FINDINGS_SOURCES for issue in issues
    )


def render_gate_table(result: GateResult) -> str:
    verdict = "PASS" if result.passed else "FAIL"
    lines = [f"appsec-kg gate: {verdict}"]
    message = result.on_pass_message if result.passed else result.on_fail_message
    if message:
        lines.append(message)
    if result.violations:
        lines.append("")
        lines.append("Violations:")
        for r in result.violations:
            lines.append(f"  ! [{r.rule_type}] {r.name}: {r.detail}")
    if result.passes:
        lines.append("")
        lines.append("Passes:")
        for r in result.passes:
            lines.append(f"  - [{r.rule_type}] {r.name}: {r.detail}")
    if not result.rules:
        lines.append("")
        lines.append("No rules defined in policy - passing vacuously.")
    return "\n".join(lines) + "\n"


__all__ = [
    "GateResult",
    "GateService",
    "RuleResult",
    "ingested_without_findings_source",
    "load_policy",
    "policy_rule_lines",
    "render_gate_table",
]
