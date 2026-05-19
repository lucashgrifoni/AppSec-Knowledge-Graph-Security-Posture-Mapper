"""Unit tests for the OpenCRE local-cache parser."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.opencre_parser import load_opencre_cache

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "opencre_demo.json"


def test_loads_demo_cache() -> None:
    cache = load_opencre_cache(FIXTURE)
    assert "764-507" in cache
    entry = cache["764-507"]
    assert entry.name.startswith("Validate")
    assert entry.frameworks["owasp_asvs"] == ["V5.1.3"]
    assert entry.frameworks["nist_800_53"] == ["SI-10"]


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ParseError):
        load_opencre_cache(tmp_path / "missing.json")


def test_invalid_json_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ParseError):
        load_opencre_cache(path)


def test_cres_must_be_list(tmp_path: Path) -> None:
    path = tmp_path / "wrong.json"
    path.write_text(json.dumps({"cres": "nope"}), encoding="utf-8")
    with pytest.raises(ParseError):
        load_opencre_cache(path)
