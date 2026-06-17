"""External configuration schema for appsec-kg.

Defines and validates the ``appsec-kg.config.yaml`` contract: scoring weights,
caps, bonuses, EPSS thresholds and required control families. ``load_config``
parses and validates such a file, returning defaults when it is absent.

NOTE: this schema and loader are implemented and validated, but they are **not
yet wired into the scorer** - the hardcoded defaults in ``scoring_service.py``
always apply at runtime. Applying the loaded config to override those defaults
is tracked as backlog (see ``docs/ROADMAP.md``). Authoring the file is optional;
the demo workspace ships without one.
"""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from appsec_kg.errors import AppSecKgError


class ScoringWeights(BaseModel):
    model_config = ConfigDict(extra="forbid")

    penalty_critical_finding: int = Field(default=-20, le=0)
    penalty_high_finding: int = Field(default=-8, le=0)
    penalty_critical_dep_internet: int = Field(default=-15, le=0)
    penalty_high_dep: int = Field(default=-5, le=0)
    penalty_pipeline_no_sbom: int = Field(default=-10, le=0)
    penalty_pipeline_no_scan: int = Field(default=-8, le=0)
    penalty_no_threat_model_high: int = Field(default=-10, le=0)
    penalty_repo_no_owner: int = Field(default=-5, le=0)
    penalty_expired_exception: int = Field(default=-5, le=0)
    penalty_missing_control_family: int = Field(default=-7, le=0)
    penalty_epss_high: int = Field(default=-15, le=0)
    penalty_epss_medium: int = Field(default=-5, le=0)
    penalty_kev_internet: int = Field(default=-25, le=0)
    penalty_kev_internal: int = Field(default=-10, le=0)


class ScoringCaps(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cap_critical_findings: int = Field(default=-40, le=0)
    cap_high_findings: int = Field(default=-24, le=0)
    cap_critical_deps: int = Field(default=-30, le=0)
    cap_high_deps: int = Field(default=-15, le=0)
    cap_repo_no_owner: int = Field(default=-10, le=0)
    cap_epss: int = Field(default=-30, le=0)


class ScoringBonuses(BaseModel):
    model_config = ConfigDict(extra="forbid")

    bonus_threat_model: int = Field(default=5, ge=0)
    bonus_sbom_pipeline: int = Field(default=3, ge=0)
    bonus_full_control_coverage: int = Field(default=5, ge=0)
    bonus_no_open_critical: int = Field(default=5, ge=0)
    bonus_no_kev_exposure: int = Field(default=5, ge=0)
    bonus_vex_suppression: int = Field(default=2, ge=0)
    bonus_cap: int = Field(default=15, ge=0)


class EpssThresholds(BaseModel):
    model_config = ConfigDict(extra="forbid")

    high: float = Field(default=0.7, ge=0.0, le=1.0)
    medium: float = Field(default=0.3, ge=0.0, le=1.0)


class ScoringConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    base: int = Field(default=100, ge=0, le=100)
    weights: ScoringWeights = Field(default_factory=ScoringWeights)
    caps: ScoringCaps = Field(default_factory=ScoringCaps)
    bonuses: ScoringBonuses = Field(default_factory=ScoringBonuses)
    epss_thresholds: EpssThresholds = Field(default_factory=EpssThresholds)
    required_control_families: dict[str, list[str]] = Field(
        default_factory=lambda: {
            "tier_zero": ["SAST", "SCA", "Secrets", "ThreatModel"],
            "high": ["SAST", "SCA", "Secrets", "ThreatModel"],
            "medium": ["SAST", "SCA"],
            "low": ["SAST"],
        },
        description="Mapping criticality -> required control families.",
    )


class AppSecKgConfig(BaseModel):
    """Top-level config envelope.

    ``version`` lets us migrate the schema later without breaking older files.
    """

    model_config = ConfigDict(extra="forbid")

    version: str = Field(default="1.0")
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)


def load_config(path: Path | None) -> AppSecKgConfig:
    """Load and validate an ``appsec-kg.config.yaml`` file, returning defaults if absent."""
    if path is None or not path.is_file():
        return AppSecKgConfig()
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise AppSecKgError(
            f"{path}: invalid YAML: {exc}",
            code="CONFIG_ERROR",
            hint="Check the YAML syntax of your config file.",
        ) from exc
    if not isinstance(raw, dict):
        raise AppSecKgError(
            f"{path}: config root must be a mapping",
            code="CONFIG_ERROR",
        )
    try:
        return AppSecKgConfig.model_validate(raw)
    except PydanticValidationError as exc:
        raise AppSecKgError(
            f"{path}: invalid appsec-kg config: {exc.errors()}",
            code="CONFIG_ERROR",
            hint="Run with no config to fall back to defaults.",
        ) from exc


__all__ = [
    "AppSecKgConfig",
    "EpssThresholds",
    "ScoringBonuses",
    "ScoringCaps",
    "ScoringConfig",
    "ScoringWeights",
    "load_config",
]
