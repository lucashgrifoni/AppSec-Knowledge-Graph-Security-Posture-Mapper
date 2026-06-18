"""Property-based tests for the scoring algebra (``domain/scoring.py``).

These pin the invariants of the explainable scorer so future changes (e.g. an
SSVC dimension or an EPSS-derived LEV metric) cannot silently break score
clamping, the bonus cap, or the capped-penalty accumulator.
"""

from __future__ import annotations

from hypothesis import given
from hypothesis import strategies as st

from appsec_kg.domain.scoring import (
    GRADE_ORDER,
    ApplicationScore,
    PenaltyAccumulator,
    ScoreFactor,
    apply_capped_penalty,
)


def _factors(impact_strategy):
    return st.lists(
        st.builds(
            ScoreFactor,
            rule_id=st.text(min_size=1, max_size=8),
            description=st.text(max_size=20),
            impact=impact_strategy,
        ),
        max_size=20,
    )


@given(
    base=st.integers(min_value=0, max_value=100),
    bonus_cap=st.integers(min_value=0, max_value=50),
    pos=_factors(st.integers(min_value=0, max_value=100)),
    neg=_factors(st.integers(min_value=-100, max_value=0)),
)
def test_score_always_clamped_0_100(base, bonus_cap, pos, neg):
    s = ApplicationScore(
        application_id="app:x",
        application_name="X",
        criticality="high",
        exposure="internal",
        base=base,
        bonus_cap=bonus_cap,
        positive_factors=pos,
        negative_factors=neg,
    )
    assert 0 <= s.score() <= 100
    assert s.grade() in GRADE_ORDER


@given(
    bonus_cap=st.integers(min_value=0, max_value=50),
    pos=_factors(st.integers(min_value=0, max_value=100)),
)
def test_applied_positive_respects_cap(bonus_cap, pos):
    s = ApplicationScore(
        application_id="a",
        application_name="a",
        criticality="low",
        exposure="internal",
        base=100,
        bonus_cap=bonus_cap,
        positive_factors=pos,
    )
    assert s.applied_positive() == min(s.raw_positive(), bonus_cap)
    assert s.applied_positive() <= bonus_cap


@given(
    cap=st.integers(min_value=-100, max_value=0),
    penalties=st.lists(st.integers(min_value=-50, max_value=0), max_size=20),
)
def test_capped_penalty_never_crosses_cap(cap, penalties):
    state = PenaltyAccumulator()
    applied_sum = 0
    for p in penalties:
        impact = apply_capped_penalty(state, p, cap)
        if impact is not None:
            assert impact <= 0
            applied_sum += impact
    # the accumulator is never more negative than the cap, never positive,
    # and always equals the sum of the impacts actually applied
    assert cap <= state.applied <= 0
    assert state.applied == applied_sum


@given(
    cap=st.integers(min_value=-100, max_value=-1),
    penalties=st.lists(st.integers(min_value=-50, max_value=-1), min_size=1, max_size=30),
)
def test_capped_penalty_stays_exhausted(cap, penalties):
    state = PenaltyAccumulator()
    exhausted = False
    for p in penalties:
        impact = apply_capped_penalty(state, p, cap)
        if exhausted:
            assert impact is None  # once exhausted, never applies again
        if impact is None:
            exhausted = True


@given(a=st.integers(min_value=0, max_value=100), b=st.integers(min_value=0, max_value=100))
def test_grade_is_monotonic_with_score(a, b):
    def grade_for(value: int) -> str:
        return ApplicationScore(
            application_id="a",
            application_name="a",
            criticality="low",
            exposure="internal",
            base=value,
            bonus_cap=0,
        ).grade()

    # with no factors and bonus_cap 0, score() == base (already in [0, 100])
    if a >= b:
        assert GRADE_ORDER.index(grade_for(a)) <= GRADE_ORDER.index(grade_for(b))
