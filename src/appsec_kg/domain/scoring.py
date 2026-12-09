"""Explainable posture scoring.

Every score factor carries a rule id, human-readable description, integer impact
(+/-), the related entity id and a pointer to evidence/provenance. The final
score is clamped to [0, 100] and mapped to a letter grade. Scoring is
deterministic: re-running the same graph produces the same factors in the same
order.
"""

from __future__ import annotations

from collections.abc import Collection, Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from appsec_kg.domain.enums import FindingStatus

if TYPE_CHECKING:
    from appsec_kg.domain.entities import Application, Dependency, VexStatement

# Statuses that say the finding is not a risk at all, with or without an exception.
_NOT_A_RISK: frozenset[FindingStatus] = frozenset(
    {FindingStatus.RESOLVED, FindingStatus.FALSE_POSITIVE}
)


def finding_is_open_risk(status: FindingStatus, *, excepted: bool) -> bool:
    """Whether a finding in ``status`` still counts as risk in the score, queries and gate.

    ``resolved`` and ``false_positive`` never do. ``accepted_risk`` does until an active,
    unexpired exception covers the finding (``excepted``): the status alone is a claim
    anyone producing the scan can make, the exception is the recorded decision. Every
    other status does. ``SCR-001`` / ``SCR-002`` also skip an excepted finding in any
    status; the risk queries list one unless it is ``accepted_risk``.
    """
    if status in _NOT_A_RISK:
        return False
    return not (status is FindingStatus.ACCEPTED_RISK and excepted)


def winning_vex_statement(
    statements: Iterable[VexStatement],
    app: Application,
    dep: Dependency,
    application_refs: Collection[str],
) -> VexStatement | None:
    """The statement that decides a vulnerability of ``dep`` in ``app``, if any.

    Among ``statements`` (those on the vulnerability) that apply to ``dep`` in ``app``
    (:meth:`VexStatement.applies_to`), the latest ``issued_at`` wins, ties broken by
    ``issuer``. ``application_refs`` holds the id and name of every catalogued application.
    The score and the ``vex-suppressed-vulnerabilities`` query both decide with it.
    """
    winning: VexStatement | None = None
    for stmt in statements:
        if not stmt.applies_to(app, dep, application_refs):
            continue
        if winning is None or (stmt.issued_at, stmt.issuer) > (winning.issued_at, winning.issuer):
            winning = stmt
    return winning


@dataclass(frozen=True)
class ScoreFactor:
    rule_id: str
    description: str
    impact: int
    related_entity_id: str | None = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def sign(self) -> str:
        return "+" if self.impact >= 0 else ""


@dataclass
class ApplicationScore:
    application_id: str
    application_name: str
    criticality: str
    exposure: str
    base: int
    bonus_cap: int
    positive_factors: list[ScoreFactor] = field(default_factory=list)
    negative_factors: list[ScoreFactor] = field(default_factory=list)
    # Names of the third-party scoring rules (entry points) that ran on this score.
    plugins_applied: list[str] = field(default_factory=list)

    def raw_positive(self) -> int:
        return sum(f.impact for f in self.positive_factors)

    def raw_negative(self) -> int:
        return sum(f.impact for f in self.negative_factors)

    def applied_positive(self) -> int:
        """Bonus actually added (capped)."""
        return min(self.raw_positive(), self.bonus_cap)

    def score(self) -> int:
        total = self.base + self.applied_positive() + self.raw_negative()
        return max(0, min(100, total))

    def grade(self) -> str:
        s = self.score()
        if s >= 90:
            return "A"
        if s >= 75:
            return "B"
        if s >= 60:
            return "C"
        if s >= 45:
            return "D"
        return "F"

    def to_dict(self) -> dict[str, Any]:
        return {
            "application_id": self.application_id,
            "application_name": self.application_name,
            "criticality": self.criticality,
            "exposure": self.exposure,
            "score": self.score(),
            "grade": self.grade(),
            "base": self.base,
            "positive_applied": self.applied_positive(),
            "positive_raw": self.raw_positive(),
            "bonus_cap": self.bonus_cap,
            "negative": self.raw_negative(),
            "positive_factors": [
                {
                    "rule_id": f.rule_id,
                    "description": f.description,
                    "impact": f.impact,
                    "related_entity_id": f.related_entity_id,
                    "evidence": f.evidence,
                }
                for f in self.positive_factors
            ],
            "negative_factors": [
                {
                    "rule_id": f.rule_id,
                    "description": f.description,
                    "impact": f.impact,
                    "related_entity_id": f.related_entity_id,
                    "evidence": f.evidence,
                }
                for f in self.negative_factors
            ],
            "plugins_applied": list(self.plugins_applied),
        }


@dataclass
class GroupedScore:
    """Posture aggregated across the applications that share a dimension value.

    Conservative on purpose: ``worst_grade`` / ``min_score`` reflect the weakest
    application in the group - the view a release gate would trust.
    """

    dimension: str
    group_key: str
    group_label: str
    app_count: int
    worst_grade: str
    average_score: int
    min_score: int
    max_score: int
    application_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            # `group` is a display name: not unique (two owners can share a name) and not
            # stable across renames. `group_key` is the id downstream consumers join on.
            "group_key": self.group_key,
            "group": self.group_label,
            "app_count": self.app_count,
            "worst_grade": self.worst_grade,
            "average_score": self.average_score,
            "min_score": self.min_score,
            "max_score": self.max_score,
            "application_ids": self.application_ids,
        }


SCORING_BASE = 100
BONUS_CAP = 15
GRADE_ORDER = ["A", "B", "C", "D", "F"]


@dataclass
class PenaltyAccumulator:
    """Tracks how many negative score points have already been applied within a single cap budget.

    ``applied`` is always <= 0 because it accumulates penalties (negative integers).
    A ``cap`` is also a negative integer that bounds how negative ``applied`` can get.
    """

    applied: int = 0

    def remaining(self, cap: int) -> int:
        """How many more negative points can still be applied before hitting ``cap``."""
        return cap - self.applied

    def is_exhausted(self, cap: int) -> bool:
        return self.applied <= cap


def apply_capped_penalty(state: PenaltyAccumulator, penalty: int, cap: int) -> int | None:
    """Apply ``penalty`` (<= 0) to ``state`` without crossing ``cap`` (<= 0).

    Returns the real impact applied (a non-positive integer), or ``None`` when the cap
    has already been reached.

    Examples
    --------
    >>> apply_capped_penalty(PenaltyAccumulator(), -20, -40)
    -20
    >>> apply_capped_penalty(PenaltyAccumulator(applied=-20), -20, -40)
    -20
    >>> apply_capped_penalty(PenaltyAccumulator(applied=-40), -20, -40) is None
    True
    >>> apply_capped_penalty(PenaltyAccumulator(applied=-30), -20, -40)
    -10
    """
    if state.is_exhausted(cap):
        return None
    # ``cap - state.applied`` is the most negative impact still allowed.
    # max() picks the less-negative value between the requested penalty and the remaining budget.
    impact = max(penalty, cap - state.applied)
    state.applied += impact
    return impact
