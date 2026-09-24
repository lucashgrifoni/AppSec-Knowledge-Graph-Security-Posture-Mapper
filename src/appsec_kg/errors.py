"""Unified error hierarchy for appsec-kg.

All recoverable failures raised by parsers, services, the CLI, gates, and
diff/baseline tooling inherit from :class:`AppSecKgError`. Each error carries
a stable ``code`` so the CLI can render ``[CODE] message`` and the optional
``hint`` line consistently across every command.
"""

from __future__ import annotations


class AppSecKgError(Exception):
    """Base class for every recoverable error raised by appsec-kg."""

    code: str = "APPSEC_KG_ERROR"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        hint: str | None = None,
    ) -> None:
        super().__init__(message)
        if code:
            self.code = code
        self.hint = hint


class WorkspaceError(AppSecKgError):
    """Workspace path missing, unreadable, or structurally invalid."""

    code = "WORKSPACE_ERROR"


class ParseError(AppSecKgError, ValueError):
    """Raised when a parser cannot read or validate an input file.

    Inherits from :class:`ValueError` as well, preserving compatibility with
    callers that historically caught ``ValueError``.
    """

    code = "PARSE_ERROR"


class IngestError(AppSecKgError):
    code = "INGEST_ERROR"


class QueryError(AppSecKgError):
    code = "QUERY_ERROR"


class UnknownQueryError(QueryError, ValueError):
    """Raised when a caller asks for a query that is not in the catalog."""

    code = "UNKNOWN_QUERY"


class ScoringError(AppSecKgError):
    code = "SCORING_ERROR"


class ExportError(AppSecKgError):
    code = "EXPORT_ERROR"


class GateError(AppSecKgError):
    code = "GATE_ERROR"


class GateNotEvaluatedError(GateError):
    """The gate could not evaluate the policy, so its verdict means nothing.

    Distinct from a gate *violation* (which is a real, evaluated FAIL) and from a
    configuration error. Raised when there is nothing to evaluate - an empty graph or
    a policy with no rules - so the gate fails closed instead of reporting a vacuous
    PASS that CI would read as a genuine green.
    """

    code = "GATE_NOT_EVALUATED"


class DiffError(AppSecKgError):
    code = "DIFF_ERROR"


class ValidationError(AppSecKgError):
    code = "VALIDATION_ERROR"


__all__ = [
    "AppSecKgError",
    "DiffError",
    "ExportError",
    "GateError",
    "GateNotEvaluatedError",
    "IngestError",
    "ParseError",
    "QueryError",
    "ScoringError",
    "UnknownQueryError",
    "ValidationError",
    "WorkspaceError",
]
