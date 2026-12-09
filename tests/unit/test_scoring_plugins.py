"""Third-party scoring rules registered under the `appsec_kg.scoring_rules` entry points.

A rule that raised was dropped with `except Exception: continue` and nothing logged, though
the docstring said failures were logged. The entry points were scanned again for every
application scored, and nothing in the score said a plugin had changed it. The scorer now
discovers the rules once per `ScoringService`, logs a rule that raises
(`scoring_plugin_failed`, with its name and distribution) and discards what it changed on
that score, and lists the rules that ran in `plugins_applied`.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import pytest

from appsec_kg import plugins
from appsec_kg.application.scoring_service import ScoringService
from appsec_kg.domain.entities import Application, Provenance
from appsec_kg.domain.scoring import ScoreFactor
from appsec_kg.infrastructure.graph.networkx_graph import SecurityGraph
from appsec_kg.plugins import SCORING_RULE_GROUP

NOW = datetime(2026, 9, 1, tzinfo=UTC)
PROV = Provenance(source="test", ingested_at=NOW, parser="test")


class _Dist:
    def __init__(self, name: str) -> None:
        self.name = name


class _EntryPoint:
    """Stands in for `importlib.metadata.EntryPoint`: what `plugins._load_one` reads."""

    def __init__(self, name: str, obj: Any, *, dist: str = "acme-rules") -> None:
        self.name = name
        self.group = SCORING_RULE_GROUP
        self.dist = _Dist(dist)
        self._obj = obj

    def load(self) -> Any:
        if isinstance(self._obj, Exception):
            raise self._obj
        return self._obj


class _Registry:
    def __init__(self) -> None:
        self.entry_points: list[_EntryPoint] = []
        self.scans = 0

    def add(self, name: str, obj: Any) -> None:
        self.entry_points.append(_EntryPoint(name, obj))

    def __call__(self, *, group: str) -> list[_EntryPoint]:
        if group == SCORING_RULE_GROUP:
            self.scans += 1
        return [ep for ep in self.entry_points if ep.group == group]


@pytest.fixture
def registry(monkeypatch: pytest.MonkeyPatch) -> _Registry:
    fake = _Registry()
    monkeypatch.setattr(plugins, "entry_points", fake)
    return fake


def _graph(*app_ids: str) -> SecurityGraph:
    graph = SecurityGraph()
    for app_id in app_ids:
        graph.add_entity(Application(id=app_id, name=app_id, observed_at=NOW, provenance=PROV))
    return graph


def _penalty(rule_id: str) -> Callable[..., None]:
    def rule(graph: SecurityGraph, app: Application, score: Any) -> None:
        score.negative_factors.append(
            ScoreFactor(rule_id=rule_id, description=rule_id, impact=-3, related_entity_id=app.id)
        )

    return rule


def _rules(score: Any) -> list[str]:
    return [f.rule_id for f in score.negative_factors if f.rule_id.startswith("ACME")]


def test_rules_are_discovered_once_per_service(registry: _Registry) -> None:
    registry.add("acme-rule", _penalty("ACME-1"))
    service = ScoringService(now=NOW)
    graph = _graph("app:a", "app:b", "app:c")

    service.score_applications(graph)
    service.score_applications(graph)

    assert registry.scans == 1


def test_a_rule_that_runs_is_listed_in_plugins_applied(registry: _Registry) -> None:
    registry.add("acme-rule", _penalty("ACME-1"))

    [score] = ScoringService(now=NOW).score_applications(_graph("app:a"))

    assert _rules(score) == ["ACME-1"]
    assert score.plugins_applied == ["acme-rule"]
    assert score.to_dict()["plugins_applied"] == ["acme-rule"]


def test_without_plugins_the_score_lists_none(registry: _Registry) -> None:
    [score] = ScoringService(now=NOW).score_applications(_graph("app:a"))

    assert score.plugins_applied == []
    assert score.to_dict()["plugins_applied"] == []


def test_a_rule_that_raises_is_logged_and_its_changes_discarded(
    registry: _Registry, caplog: pytest.LogCaptureFixture
) -> None:
    def broken(graph: SecurityGraph, app: Application, score: Any) -> None:
        _penalty("ACME-BROKEN")(graph, app, score)
        score.positive_factors.clear()
        raise RuntimeError("boom")

    registry.add("acme-broken", broken)
    registry.add("acme-rule", _penalty("ACME-1"))
    caplog.set_level(logging.WARNING)

    [score] = ScoringService(now=NOW).score_applications(_graph("app:a"))

    assert _rules(score) == ["ACME-1"]
    assert score.positive_factors, "the failed rule's changes must be rolled back"
    assert score.plugins_applied == ["acme-rule"]
    [record] = [r for r in caplog.records if "scoring_plugin_failed" in r.getMessage()]
    message = record.getMessage()
    assert record.levelno == logging.WARNING
    for expected in ("acme-broken", "acme-rules", "app:a", "boom"):
        assert expected in message


def test_a_rule_that_fails_to_load_is_skipped_and_logged(
    registry: _Registry, caplog: pytest.LogCaptureFixture
) -> None:
    registry.add("acme-missing", ImportError("no module named acme"))
    caplog.set_level(logging.WARNING)

    [score] = ScoringService(now=NOW).score_applications(_graph("app:a"))

    assert score.plugins_applied == []
    assert any(
        "plugin_load_failed" in r.getMessage() and "acme-missing" in r.getMessage()
        for r in caplog.records
    )
