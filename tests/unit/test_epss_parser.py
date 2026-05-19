"""Unit tests for the EPSS feed loader."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_kg.errors import ParseError
from appsec_kg.infrastructure.parsers.epss_parser import load_epss_feed

FIXTURE_CSV = Path(__file__).resolve().parents[1] / "fixtures" / "epss_demo.csv"


def test_load_csv_with_header_and_score_date() -> None:
    scores = load_epss_feed(FIXTURE_CSV)
    assert "CVE-2021-44999" in scores
    entry = scores["CVE-2021-44999"]
    assert entry.epss == pytest.approx(0.92110)
    assert entry.percentile == pytest.approx(0.99410)
    assert entry.observed_at.year == 2026


def test_load_csv_lowercase_cve_normalized(tmp_path: Path) -> None:
    csv_path = tmp_path / "mixed.csv"
    csv_path.write_text(
        "cve,epss,percentile\ncve-2024-9999,0.5,0.7\n",
        encoding="utf-8",
    )
    scores = load_epss_feed(csv_path)
    assert "CVE-2024-9999" in scores


def test_load_csv_skips_out_of_range_rows(tmp_path: Path) -> None:
    csv_path = tmp_path / "bad.csv"
    csv_path.write_text(
        "cve,epss,percentile\nCVE-2024-OK,0.4,0.8\nCVE-2024-BAD,1.5,2.0\nCVE-2024-OK2,0.1,0.2\n",
        encoding="utf-8",
    )
    scores = load_epss_feed(csv_path)
    assert set(scores) == {"CVE-2024-OK", "CVE-2024-OK2"}


def test_load_json_array(tmp_path: Path) -> None:
    json_path = tmp_path / "feed.json"
    json_path.write_text(
        json.dumps(
            [
                {"cve": "CVE-2024-0001", "epss": 0.6, "percentile": 0.9},
                {"cve": "CVE-2024-0002", "epss": 0.05, "percentile": 0.4},
            ]
        ),
        encoding="utf-8",
    )
    scores = load_epss_feed(json_path)
    assert scores["CVE-2024-0001"].epss == pytest.approx(0.6)
    assert scores["CVE-2024-0002"].percentile == pytest.approx(0.4)


def test_load_json_wrapper(tmp_path: Path) -> None:
    json_path = tmp_path / "feed.json"
    json_path.write_text(
        json.dumps(
            {
                "score_date": "2026-05-19T00:00:00Z",
                "data": [{"cve": "CVE-2024-0003", "epss": 0.2, "percentile": 0.7}],
            }
        ),
        encoding="utf-8",
    )
    scores = load_epss_feed(json_path)
    entry = scores["CVE-2024-0003"]
    assert entry.observed_at.year == 2026
    assert entry.observed_at.month == 5


def test_missing_file_raises_parse_error(tmp_path: Path) -> None:
    with pytest.raises(ParseError):
        load_epss_feed(tmp_path / "missing.csv")


def test_empty_csv_raises_parse_error(tmp_path: Path) -> None:
    path = tmp_path / "empty.csv"
    path.write_text("", encoding="utf-8")
    with pytest.raises(ParseError):
        load_epss_feed(path)


def test_csv_missing_required_headers_raises(tmp_path: Path) -> None:
    path = tmp_path / "bad-header.csv"
    path.write_text("cve_id,score\nCVE-1,0.5\n", encoding="utf-8")
    with pytest.raises(ParseError):
        load_epss_feed(path)
