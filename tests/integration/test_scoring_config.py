"""`appsec-kg.config.yaml` drives the scorer, and its absence changes nothing."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError
from typer.testing import CliRunner

from appsec_kg.application.graph_service import GraphService
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.config import EpssThresholds, ScoringConfig, ScoringWeights, load_config
from appsec_kg.errors import AppSecKgError
from appsec_kg.presentation.cli import app

DEMO = Path(__file__).resolve().parents[2] / "examples" / "demo-workspace"
runner = CliRunner()


@pytest.fixture(scope="module")
def graph_path(tmp_path_factory: pytest.TempPathFactory) -> Path:
    out = tmp_path_factory.mktemp("cfg") / "graph.json"
    result = runner.invoke(app, ["ingest", str(DEMO), "--out", str(out)])
    assert result.exit_code == 0, result.output
    return out


def _scores(*args: str) -> dict[str, int]:
    result = runner.invoke(app, [*args])
    assert result.exit_code == 0, result.output
    return {s["application_id"]: s["score"] for s in json.loads(result.stdout)["scores"]}


def test_explicit_default_config_matches_no_config(graph_path: Path, tmp_path: Path) -> None:
    config = tmp_path / "appsec-kg.config.yaml"
    config.write_text("version: '1.0'\n", encoding="utf-8")
    plain = _scores("score", str(graph_path), "--format", "json")
    configured = _scores("--config", str(config), "score", str(graph_path), "--format", "json")
    assert configured == plain


def test_config_weight_changes_the_score(graph_path: Path, tmp_path: Path) -> None:
    # Payments API carries critical findings (SCR-001); zeroing that weight lifts its score.
    config = tmp_path / "appsec-kg.config.yaml"
    config.write_text("scoring:\n  weights:\n    penalty_critical_finding: 0\n", encoding="utf-8")
    plain = _scores("score", str(graph_path), "--format", "json")
    configured = _scores("--config", str(config), "score", str(graph_path), "--format", "json")
    assert configured["app:payments-api"] > plain["app:payments-api"]


def test_config_reaches_gate_report_badge_and_explain(graph_path: Path, tmp_path: Path) -> None:
    config = tmp_path / "appsec-kg.config.yaml"
    config.write_text("scoring:\n  base: 40\n", encoding="utf-8")
    explain = runner.invoke(
        app, ["--config", str(config), "explain", str(graph_path), "app:admin-portal", "-f", "json"]
    )
    assert explain.exit_code == 0, explain.output
    assert json.loads(explain.stdout)["score"]["base"] == 40
    for command in (
        ["report", str(graph_path), "--out", str(tmp_path / "r.md")],
        ["badge", str(graph_path), "--out", str(tmp_path / "b.svg")],
    ):
        assert runner.invoke(app, ["--config", str(config), *command]).exit_code == 0
    assert "40" in (tmp_path / "r.md").read_text(encoding="utf-8")


def test_missing_config_file_is_a_configuration_error(graph_path: Path, tmp_path: Path) -> None:
    result = runner.invoke(app, ["--config", str(tmp_path / "nope.yaml"), "score", str(graph_path)])
    assert result.exit_code == 2
    assert "CONFIG_ERROR" in result.output


@pytest.mark.parametrize(
    "body",
    [
        "scoring:\n  weights:\n    penalty_critical_finding: 5\n",  # a penalty must be <= 0
        "scoring:\n  epss_thresholds:\n    high: 0.2\n    medium: 0.5\n",  # medium above high
        "scoring:\n  required_control_families:\n    high: [SAST]\n",  # criticalities missing
        "scoring:\n  unknown_key: 1\n",
        "base: &a 1\nother: *a\n",  # YAML aliases are refused, as in workspace files
        "- not\n- a mapping\n",
    ],
)
def test_invalid_config_is_a_configuration_error(
    graph_path: Path, tmp_path: Path, body: str
) -> None:
    config = tmp_path / "appsec-kg.config.yaml"
    config.write_text(body, encoding="utf-8")
    result = runner.invoke(app, ["--config", str(config), "score", str(graph_path)])
    assert result.exit_code == 2, result.output
    assert "CONFIG_ERROR" in result.output
    assert "Traceback" not in result.output


def test_epss_thresholds_must_be_ordered() -> None:
    with pytest.raises(ValidationError):
        EpssThresholds(high=0.2, medium=0.5)


def test_required_families_come_from_the_config(graph_path: Path) -> None:
    graph = GraphService().load(graph_path)
    families = {
        "tier_zero": ["SAST"],
        "high": ["SAST"],
        "medium": ["SAST"],
        "low": ["SAST"],
    }
    plain = {s.application_id: s for s in ScoringService().score_applications(graph)}
    relaxed = {
        s.application_id: s
        for s in ScoringService(
            config=ScoringConfig(required_control_families=families)
        ).score_applications(graph)
    }
    # Admin Portal misses required families by default (SCR-010); with only SAST required it does not.
    rule_ids = lambda score: {f.rule_id for f in score.negative_factors}  # noqa: E731
    assert "SCR-010" in rule_ids(plain["app:admin-portal"])
    assert "SCR-010" not in rule_ids(relaxed["app:admin-portal"])


def test_library_load_config_still_defaults_when_absent(tmp_path: Path) -> None:
    assert load_config(tmp_path / "absent.yaml").scoring == ScoringConfig()
    assert ScoringConfig().weights == ScoringWeights()


def test_load_config_reports_readable_field_errors(tmp_path: Path) -> None:
    config = tmp_path / "c.yaml"
    config.write_text("scoring:\n  weights:\n    penalty_high_finding: 3\n", encoding="utf-8")
    with pytest.raises(AppSecKgError) as info:
        load_config(config)
    assert "scoring.weights.penalty_high_finding" in str(info.value)
