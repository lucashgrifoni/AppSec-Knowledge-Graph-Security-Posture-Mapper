"""Pydantic schema for ``gate.yaml`` policies consumed by ``appsec-kg gate``.

The schema is intentionally small and ``extra="forbid"``-strict so typos break
fast in CI rather than silently letting risk through.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

GateRuleType = Literal["query_max", "min_score", "max_severity", "policy_coverage_min"]


class GateRule(BaseModel):
    """A single rule inside the policy.

    Different rule ``type`` values use different fields; we keep them all
    optional here and validate semantics at evaluation time so policy authors
    get a clean Pydantic error for unknown keys.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1)
    type: GateRuleType
    description: str | None = None

    # query_max
    query: str | None = Field(default=None, description="Catalog query name to evaluate.")
    max_rows: int | None = Field(default=None, ge=0, description="Allowed row count for query_max.")
    filter: dict[str, str] | None = Field(
        default=None,
        description="Optional key/value filter applied row-by-row before counting.",
    )

    # min_score
    by: Literal["application"] | None = Field(
        default=None, description="Score dimension for min_score (currently only 'application')."
    )
    threshold: int | None = Field(
        default=None,
        ge=0,
        le=100,
        description="Minimum acceptable score for min_score rules.",
    )

    # max_severity
    severity: Literal["info", "low", "medium", "high", "critical"] | None = Field(
        default=None,
        description=(
            "For max_severity, the highest severity that is still allowed. "
            "Findings strictly above this level fail the rule."
        ),
    )
    finding_status: Literal["open", "triaged", "in_progress"] | None = Field(
        default="open",
        description=(
            "Only findings in this status count toward max_severity (default 'open'). "
            "'open' also takes 'accepted_risk' findings no active exception covers."
        ),
    )

    # policy_coverage_min
    control_family: str | None = Field(default=None, description="Required control family.")
    min_coverage_pct: int | None = Field(
        default=None, ge=0, le=100, description="Minimum coverage percentage."
    )


class GatePolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: str = Field(..., description="Policy schema version (currently '1.0').")
    rules: list[GateRule] = Field(default_factory=list)
    on_pass: dict[str, str] = Field(default_factory=dict)
    on_fail: dict[str, str] = Field(default_factory=dict)


__all__ = ["GatePolicy", "GateRule", "GateRuleType"]
