"""Observability surface: structured logging, run-id context, soon OTel hooks."""

from appsec_kg.observability.logger import (
    bind_run_context,
    clear_context,
    configure,
    get_logger,
    new_run_id,
)

__all__ = [
    "bind_run_context",
    "clear_context",
    "configure",
    "get_logger",
    "new_run_id",
]
