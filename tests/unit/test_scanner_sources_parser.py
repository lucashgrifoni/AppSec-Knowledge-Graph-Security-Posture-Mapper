"""Unit tests for the `findings/sources.yaml` parser (scanner file -> application/repository)."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.scanner_sources_parser import (
    ScannerSource,
    parse_scanner_sources,
)


def _write(tmp_path: Path, text: str) -> Path:
    target = tmp_path / "sources.yaml"
    target.write_text(text, encoding="utf-8")
    return target


def test_missing_file_means_no_links(tmp_path: Path) -> None:
    assert parse_scanner_sources(tmp_path / "sources.yaml") == {}


def test_entries_map_file_names_to_their_links(tmp_path: Path) -> None:
    path = _write(
        tmp_path,
        """
sources:
  - file: a.gitleaks.json
    repository_id: repo:a
  - file: a.trivy.json
    application_id: app:a
  - file: b.grype.json
    application_id: app:b
    repository_id: repo:b
""",
    )
    assert parse_scanner_sources(path) == {
        "a.gitleaks.json": ScannerSource(application_id=None, repository_id="repo:a"),
        "a.trivy.json": ScannerSource(application_id="app:a", repository_id=None),
        "b.grype.json": ScannerSource(application_id="app:b", repository_id="repo:b"),
    }


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("sources: {a.trivy.json: app:a}\n", "'sources' must be a list"),
        ("sources: [a.trivy.json]\n", "sources[0] must be a mapping"),
        ("sources:\n  - application_id: app:a\n", "sources[0] missing required field 'file'"),
        ("sources:\n  - file: a.trivy.json\n", "must declare application_id or repository_id"),
        (
            "sources:\n  - file: a.trivy.json\n    application_id: ''\n",
            "application_id must be a non-empty string",
        ),
        (
            "sources:\n  - {file: a.trivy.json, repository_id: repo:a}\n"
            "  - {file: a.trivy.json, repository_id: repo:b}\n",
            "sources[1] repeats file 'a.trivy.json'",
        ),
    ],
    ids=["not-a-list", "entry-not-mapping", "no-file", "no-link", "empty-id", "duplicate-file"],
)
def test_malformed_sources_raise(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(ParseError, match=re.escape(message)):
        parse_scanner_sources(_write(tmp_path, text))
