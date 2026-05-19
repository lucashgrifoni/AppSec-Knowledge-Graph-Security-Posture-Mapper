"""Unit tests for the CISA KEV loader."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.kev_parser import load_kev_feed

DEMO_FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "kev_demo.json"


def test_load_demo_feed_normalizes_cve_to_upper() -> None:
    entries = load_kev_feed(DEMO_FIXTURE)
    assert "CVE-2021-44999" in entries
    entry = entries["CVE-2021-44999"]
    assert entry.ransomware_use is True
    assert entry.added_at is not None
    assert entry.added_at.year == 2024


def test_ransomware_unknown_maps_to_false() -> None:
    entries = load_kev_feed(DEMO_FIXTURE)
    assert entries["CVE-2022-98765"].ransomware_use is False


def test_missing_file_raises_parse_error(tmp_path: Path) -> None:
    with pytest.raises(ParseError):
        load_kev_feed(tmp_path / "missing.json")


def test_invalid_json_raises_parse_error(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{nope", encoding="utf-8")
    with pytest.raises(ParseError):
        load_kev_feed(path)


def test_top_level_without_vulnerabilities_raises(tmp_path: Path) -> None:
    path = tmp_path / "weird.json"
    path.write_text(json.dumps({"title": "x"}), encoding="utf-8")
    with pytest.raises(ParseError):
        load_kev_feed(path)


def test_entry_without_cve_id_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "partial.json"
    payload = {
        "vulnerabilities": [
            {"cveID": "CVE-2024-1", "dateAdded": "2024-01-01"},
            {"vendorProject": "no-cve"},
        ]
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    entries = load_kev_feed(path)
    assert set(entries) == {"CVE-2024-1"}


def test_malformed_date_does_not_crash(tmp_path: Path) -> None:
    path = tmp_path / "bad-date.json"
    payload = {
        "vulnerabilities": [
            {"cveID": "CVE-2024-2", "dateAdded": "not-a-date"},
        ]
    }
    path.write_text(json.dumps(payload), encoding="utf-8")
    entries = load_kev_feed(path)
    assert entries["CVE-2024-2"].added_at is None
