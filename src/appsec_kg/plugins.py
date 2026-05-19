"""Plugin discovery for parsers, queries, and scoring rules.

Third-party packages can register extensions by declaring entry points in
their own ``pyproject.toml``::

    [project.entry-points."appsec_kg.parsers"]
    my-tool = "my_pkg.my_parser:parse_my_tool"

    [project.entry-points."appsec_kg.queries"]
    my-query = "my_pkg.queries:my_query_definition"

    [project.entry-points."appsec_kg.scoring_rules"]
    my-rule = "my_pkg.rules:my_rule_callable"

The loader is lazy: nothing is imported until :func:`discover` is called.
Failures during import are logged but never fatal - a broken third-party
plugin must not take down the core ingest pipeline.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from importlib.metadata import EntryPoint, entry_points
from typing import Any

from appsec_kg.observability import get_logger

PARSER_GROUP = "appsec_kg.parsers"
QUERY_GROUP = "appsec_kg.queries"
SCORING_RULE_GROUP = "appsec_kg.scoring_rules"

_logger = get_logger("plugins")


@dataclass(frozen=True)
class LoadedPlugin:
    name: str
    group: str
    obj: Any
    dist: str | None
    error: str | None = None


def _load_one(ep: EntryPoint) -> LoadedPlugin:
    dist_name = ep.dist.name if ep.dist else None  # type: ignore[union-attr]
    try:
        obj = ep.load()
        return LoadedPlugin(name=ep.name, group=ep.group, obj=obj, dist=dist_name)
    except Exception as exc:  # noqa: BLE001 - we want to keep going on any error
        _logger.warning(
            "plugin_load_failed",
            group=ep.group,
            name=ep.name,
            dist=dist_name,
            error=repr(exc),
        )
        return LoadedPlugin(name=ep.name, group=ep.group, obj=None, dist=dist_name, error=str(exc))


def discover(group: str) -> list[LoadedPlugin]:
    """Return all entry points registered under ``group``.

    The list is sorted by ``(dist_name, name)`` for deterministic load order.
    """
    eps = entry_points(group=group)
    loaded = [_load_one(ep) for ep in eps]
    loaded.sort(key=lambda p: ((p.dist or ""), p.name))
    return loaded


def discover_parsers() -> dict[str, Callable[..., Any]]:
    """Return a ``{name: callable}`` map of third-party parsers.

    Built-in parsers do not go through this surface; they remain hardcoded
    in :mod:`appsec_kg.application.ingest_service` for predictability.
    """
    out: dict[str, Callable[..., Any]] = {}
    for plugin in discover(PARSER_GROUP):
        if plugin.error or not callable(plugin.obj):
            continue
        out[plugin.name] = plugin.obj
    return out


def discover_queries() -> dict[str, Any]:
    """Return a ``{name: QueryDefinition}`` map of third-party queries."""
    out: dict[str, Any] = {}
    for plugin in discover(QUERY_GROUP):
        if plugin.error or plugin.obj is None:
            continue
        out[plugin.name] = plugin.obj
    return out


def discover_scoring_rules() -> list[LoadedPlugin]:
    """Return third-party scoring rules.

    Each plugin object must be a callable
    ``(graph, app, score) -> None`` that appends to ``score.negative_factors``
    or ``score.positive_factors`` and never raises.
    """
    return [p for p in discover(SCORING_RULE_GROUP) if not p.error and callable(p.obj)]


__all__ = [
    "PARSER_GROUP",
    "QUERY_GROUP",
    "SCORING_RULE_GROUP",
    "LoadedPlugin",
    "discover",
    "discover_parsers",
    "discover_queries",
    "discover_scoring_rules",
]
