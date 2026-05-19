"""Unit tests for PenaltyAccumulator and apply_capped_penalty."""

from __future__ import annotations

from appsec_kg.domain.scoring import PenaltyAccumulator, apply_capped_penalty


def test_first_penalty_under_cap() -> None:
    state = PenaltyAccumulator()
    assert apply_capped_penalty(state, -20, -40) == -20
    assert state.applied == -20


def test_second_penalty_reaches_cap_exactly() -> None:
    state = PenaltyAccumulator(applied=-20)
    assert apply_capped_penalty(state, -20, -40) == -20
    assert state.applied == -40


def test_at_cap_returns_none() -> None:
    state = PenaltyAccumulator(applied=-40)
    assert apply_capped_penalty(state, -20, -40) is None
    assert state.applied == -40


def test_past_cap_returns_none() -> None:
    state = PenaltyAccumulator(applied=-50)
    assert apply_capped_penalty(state, -20, -40) is None
    assert state.applied == -50


def test_truncated_by_cap() -> None:
    state = PenaltyAccumulator(applied=-30)
    impact = apply_capped_penalty(state, -20, -40)
    assert impact == -10
    assert state.applied == -40


def test_zero_penalty_is_noop_but_records_zero() -> None:
    state = PenaltyAccumulator()
    assert apply_capped_penalty(state, 0, -40) == 0
    assert state.applied == 0


def test_remaining_budget() -> None:
    state = PenaltyAccumulator(applied=-30)
    assert state.remaining(-40) == -10
    assert state.remaining(-50) == -20
    assert state.remaining(-10) == 20  # already past this looser cap


def test_is_exhausted() -> None:
    assert PenaltyAccumulator(applied=-40).is_exhausted(-40) is True
    assert PenaltyAccumulator(applied=-50).is_exhausted(-40) is True
    assert PenaltyAccumulator(applied=-30).is_exhausted(-40) is False
    assert PenaltyAccumulator(applied=0).is_exhausted(-40) is False
