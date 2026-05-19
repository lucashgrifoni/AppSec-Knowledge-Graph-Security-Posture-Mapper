"""Unit tests for compute_finding_fingerprint."""

from __future__ import annotations

from appsec_kg.infrastructure.parsers._common import compute_finding_fingerprint


def test_canonical_fallback_is_deterministic() -> None:
    fp1 = compute_finding_fingerprint(
        tool="semgrep", rule_id="py.flask.csrf", location="app/views.py:42"
    )
    fp2 = compute_finding_fingerprint(
        tool="semgrep", rule_id="py.flask.csrf", location="app/views.py:42"
    )
    assert fp1 == fp2
    assert len(fp1) == 16
    assert all(c in "0123456789abcdef" for c in fp1)


def test_sarif_partial_fingerprint_priority() -> None:
    fp_via_partial = compute_finding_fingerprint(
        tool="semgrep",
        rule_id="py.flask.csrf",
        location="app/views.py:42",
        sarif_partial_fingerprints={
            "primaryLocationLineHash": "abcdef1234567890",
        },
    )
    fp_no_partial = compute_finding_fingerprint(
        tool="semgrep", rule_id="py.flask.csrf", location="app/views.py:42"
    )
    assert fp_via_partial != fp_no_partial
    # Same partial fingerprint always produces the same digest.
    fp_again = compute_finding_fingerprint(
        tool="semgrep",
        rule_id="py.flask.csrf",
        location="app/views.py:42",
        sarif_partial_fingerprints={"primaryLocationLineHash": "abcdef1234567890"},
    )
    assert fp_via_partial == fp_again


def test_partial_fingerprint_survives_position_changes() -> None:
    fp_pos_0 = compute_finding_fingerprint(
        tool="semgrep",
        rule_id="py.flask.csrf",
        location="app/views.py:42",
        sarif_partial_fingerprints={"primaryLocationLineHash": "STABLE"},
    )
    fp_pos_5 = compute_finding_fingerprint(
        tool="semgrep",
        rule_id="py.flask.csrf",
        location="app/views.py:99",  # reordered result, different line
        sarif_partial_fingerprints={"primaryLocationLineHash": "STABLE"},
    )
    assert fp_pos_0 == fp_pos_5


def test_no_partial_no_rule_no_location_still_stable() -> None:
    fp = compute_finding_fingerprint(tool="trivy", rule_id=None, location=None)
    assert len(fp) == 16
    fp_again = compute_finding_fingerprint(tool="trivy", rule_id=None, location=None)
    assert fp == fp_again


def test_extra_keys_are_part_of_canonical_input() -> None:
    fp = compute_finding_fingerprint(
        tool="trivy",
        rule_id="CVE-2024-1234",
        location="image@sha256:abc",
        extra={"package": "django", "version": "3.2.0"},
    )
    fp_swapped_extra = compute_finding_fingerprint(
        tool="trivy",
        rule_id="CVE-2024-1234",
        location="image@sha256:abc",
        extra={"version": "3.2.0", "package": "django"},
    )
    assert fp == fp_swapped_extra  # dict order does not matter

    fp_different_version = compute_finding_fingerprint(
        tool="trivy",
        rule_id="CVE-2024-1234",
        location="image@sha256:abc",
        extra={"package": "django", "version": "4.2.0"},
    )
    assert fp != fp_different_version


def test_context_region_hash_is_used_when_primary_missing() -> None:
    fp = compute_finding_fingerprint(
        tool="codeql",
        rule_id="py/sql-injection",
        location="src/views.py:55",
        sarif_partial_fingerprints={"contextRegionHash": "CTX-1"},
    )
    fp_match = compute_finding_fingerprint(
        tool="codeql",
        rule_id="py/sql-injection",
        location="src/views.py:60",  # line moved
        sarif_partial_fingerprints={"contextRegionHash": "CTX-1"},
    )
    assert fp == fp_match
