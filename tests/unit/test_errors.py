"""Unit tests for the unified error hierarchy."""

from __future__ import annotations

import pytest

from appsec_kg.errors import (
    AppSecKgError,
    DiffError,
    ExportError,
    GateError,
    IngestError,
    ParseError,
    QueryError,
    ScoringError,
    UnknownQueryError,
    ValidationError,
    WorkspaceError,
)


def test_appsec_kg_error_default_code() -> None:
    err = AppSecKgError("boom")
    assert err.code == "APPSEC_KG_ERROR"
    assert err.hint is None
    assert str(err) == "boom"


def test_error_carries_code_and_hint() -> None:
    err = WorkspaceError("not found", hint="run init")
    assert err.code == "WORKSPACE_ERROR"
    assert err.hint == "run init"


def test_error_code_override() -> None:
    err = WorkspaceError("missing", code="WORKSPACE_NOT_FOUND")
    assert err.code == "WORKSPACE_NOT_FOUND"


@pytest.mark.parametrize(
    ("error_cls", "expected_code"),
    [
        (WorkspaceError, "WORKSPACE_ERROR"),
        (ParseError, "PARSE_ERROR"),
        (IngestError, "INGEST_ERROR"),
        (QueryError, "QUERY_ERROR"),
        (UnknownQueryError, "UNKNOWN_QUERY"),
        (ScoringError, "SCORING_ERROR"),
        (ExportError, "EXPORT_ERROR"),
        (GateError, "GATE_ERROR"),
        (DiffError, "DIFF_ERROR"),
        (ValidationError, "VALIDATION_ERROR"),
    ],
)
def test_default_code_per_class(error_cls: type[AppSecKgError], expected_code: str) -> None:
    err = error_cls("oops")
    assert err.code == expected_code
    assert isinstance(err, AppSecKgError)


def test_unknown_query_inherits_query_error() -> None:
    err = UnknownQueryError("nope")
    assert isinstance(err, QueryError)
    assert isinstance(err, AppSecKgError)
    # Compat: historical callers caught ValueError.
    assert isinstance(err, ValueError)


def test_parse_error_is_value_error_for_legacy_callers() -> None:
    err = ParseError("bad yaml")
    assert isinstance(err, AppSecKgError)
    assert isinstance(err, ValueError)
