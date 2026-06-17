"""Tests for the external configuration schema and loader (``domain/config.py``).

The config schema is validated here even though it is not yet applied at
runtime (see the module note in ``config.py``); these tests pin the loader's
parse/validation behaviour so the contract stays stable for when it is wired in.
"""

from __future__ import annotations

import pytest

from appsec_kg.domain.config import AppSecKgConfig, load_config
from appsec_kg.errors import AppSecKgError


def test_defaults_match_hardcoded_scoring_constants():
    cfg = AppSecKgConfig()
    assert cfg.version == "1.0"
    assert cfg.scoring.base == 100
    assert cfg.scoring.weights.penalty_critical_finding == -20
    assert cfg.scoring.caps.cap_critical_findings == -40
    assert cfg.scoring.bonuses.bonus_cap == 15
    assert cfg.scoring.epss_thresholds.high == 0.7
    assert cfg.scoring.required_control_families["low"] == ["SAST"]


def test_load_config_returns_defaults_when_path_is_none():
    assert load_config(None) == AppSecKgConfig()


def test_load_config_returns_defaults_when_file_missing(tmp_path):
    missing = tmp_path / "absent.yaml"
    assert load_config(missing) == AppSecKgConfig()


def test_load_config_parses_and_overrides_a_weight(tmp_path):
    path = tmp_path / "appsec-kg.config.yaml"
    path.write_text(
        "version: '1.0'\nscoring:\n  weights:\n    penalty_critical_finding: -30\n",
        encoding="utf-8",
    )
    cfg = load_config(path)
    assert cfg.scoring.weights.penalty_critical_finding == -30
    # untouched fields keep their defaults
    assert cfg.scoring.weights.penalty_high_finding == -8


def test_load_config_rejects_unknown_key(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("scoring:\n  weights:\n    bogus_key: 1\n", encoding="utf-8")
    with pytest.raises(AppSecKgError) as exc:
        load_config(path)
    assert exc.value.code == "CONFIG_ERROR"


def test_load_config_rejects_non_mapping_root(tmp_path):
    path = tmp_path / "list.yaml"
    path.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(AppSecKgError) as exc:
        load_config(path)
    assert exc.value.code == "CONFIG_ERROR"


def test_load_config_rejects_invalid_yaml(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("scoring: [unclosed\n", encoding="utf-8")
    with pytest.raises(AppSecKgError) as exc:
        load_config(path)
    assert exc.value.code == "CONFIG_ERROR"


def test_load_config_rejects_out_of_range_penalty(tmp_path):
    # weights must be <= 0; a positive penalty must fail validation
    path = tmp_path / "pos.yaml"
    path.write_text("scoring:\n  weights:\n    penalty_high_finding: 5\n", encoding="utf-8")
    with pytest.raises(AppSecKgError) as exc:
        load_config(path)
    assert exc.value.code == "CONFIG_ERROR"
