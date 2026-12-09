"""Structured logging configuration for appsec-kg.

The CLI configures logging exactly once per invocation via :func:`configure`,
picking ``json`` or ``console`` rendering. Application code uses
:func:`get_logger` and never imports :mod:`structlog` directly so we can swap
the backend without touching service code.

A ``run_id`` is bound in :func:`bind_run_context` and propagated through
``structlog`` context variables, so every event for a given CLI invocation
shares the same id - useful when piping JSON logs into a CI annotation
pipeline.
"""

from __future__ import annotations

import logging
import sys
import uuid
from typing import Any

import structlog

_CONFIGURED = False

_LOG_LEVELS: dict[str, int] = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}


def new_run_id() -> str:
    """Return a fresh short, URL-safe run identifier (12 hex chars)."""
    return uuid.uuid4().hex[:12]


def configure(
    *,
    level: str = "INFO",
    format: str = "auto",  # noqa: A002 - mirrors the CLI flag name
    stream: Any = None,
) -> None:
    """Configure structlog + stdlib logging.

    ``format`` accepts ``json``, ``console``, or ``auto`` (chooses ``console``
    when ``sys.stderr`` is a TTY and ``json`` otherwise).
    Calling this more than once is a no-op so unit tests can re-import safely.
    """
    global _CONFIGURED
    out = stream or sys.stderr
    if format == "auto":
        use_json = not out.isatty()
    elif format == "json":
        use_json = True
    elif format == "console":
        use_json = False
    else:
        raise ValueError(f"unsupported log format {format!r}; expected auto|console|json")

    processors: list[Any] = [
        structlog.contextvars.merge_contextvars,
        structlog.processors.add_log_level,
        structlog.processors.TimeStamper(fmt="iso", utc=True),
    ]
    if use_json:
        processors.append(structlog.processors.JSONRenderer())
    else:
        processors.append(structlog.dev.ConsoleRenderer(colors=out.isatty()))

    structlog.configure(
        processors=processors,
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    root = logging.getLogger()
    # Reset handlers so the format switch takes effect when configure() runs again.
    for handler in list(root.handlers):
        root.removeHandler(handler)
    handler = logging.StreamHandler(out)
    handler.setFormatter(logging.Formatter("%(message)s"))
    root.addHandler(handler)
    # Explicit map, not `getattr(logging, ...)`: that resolved any uppercase attribute of
    # the module, so `BASIC_FORMAT` returned a format string and crashed `setLevel`.
    root.setLevel(_LOG_LEVELS.get(level.upper(), logging.INFO))
    _CONFIGURED = True


def get_logger(name: str | None = None) -> structlog.stdlib.BoundLogger:
    """Return a bound logger; safe to call before :func:`configure`."""
    if not _CONFIGURED:
        configure()
    return structlog.get_logger(name or "appsec_kg")


def bind_run_context(**values: Any) -> str:
    """Bind values into the structlog context vars and return the resulting run_id."""
    run_id = values.pop("run_id", None) or new_run_id()
    structlog.contextvars.bind_contextvars(run_id=run_id, **values)
    return run_id


def clear_context() -> None:
    structlog.contextvars.clear_contextvars()


__all__ = [
    "bind_run_context",
    "clear_context",
    "configure",
    "get_logger",
    "new_run_id",
]
