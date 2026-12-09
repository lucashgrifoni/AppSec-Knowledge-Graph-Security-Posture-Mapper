"""IngestService: orchestrates load -> enrich -> derive -> validate.

Thin layer. The real work lives in three single-responsibility services:

- :class:`WorkspaceLoader` reads files into a :class:`ParsedBundle`.
- :class:`RelationshipDeriver` derives typed edges in place.
- :class:`IntegrityValidator` emits non-fatal cross-reference issues.

Enrichment (EPSS / KEV / OpenCRE) lives here because it composes three
optional inputs that must run between loading and deriving for the
``graph.json`` to stay byte-identical with the historical output.
"""

from __future__ import annotations

import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from appsec_kg.application.integrity_validator import IntegrityValidator
from appsec_kg.application.parse_result import ParsedBundle
from appsec_kg.application.relationship_deriver import RelationshipDeriver
from appsec_kg.application.workspace import WorkspaceLayout
from appsec_kg.application.workspace_loader import WorkspaceLoader
from appsec_kg.infrastructure.parsers.epss_parser import EpssScore, load_epss_feed
from appsec_kg.infrastructure.parsers.kev_parser import KevEntry, load_kev_feed
from appsec_kg.infrastructure.parsers.opencre_parser import load_opencre_cache
from appsec_kg.observability import get_logger

_logger = get_logger("ingest")


def _timed(phase: str, runner: Callable[[], int | None] | Callable[[], None]) -> None:
    """Run ``runner`` and emit a structured ``phase_done`` event."""
    log = _logger.bind(phase=phase)
    start = time.perf_counter()
    count = runner()
    duration_ms = int((time.perf_counter() - start) * 1000)
    extra = {"count": count} if isinstance(count, int) else {}
    log.info("phase_done", duration_ms=duration_ms, **extra)


class IngestService:
    """Pipeline: load -> enrich -> derive -> validate."""

    def __init__(self, *, now: datetime | None = None) -> None:
        self._now = (now or datetime.now(UTC)).astimezone(UTC)
        self._loader = WorkspaceLoader(now=self._now)
        self._deriver = RelationshipDeriver(now=self._now)
        self._integrity = IntegrityValidator(now=self._now)

    @property
    def now(self) -> datetime:
        return self._now

    def ingest(
        self,
        workspace_root: str | Path,
        *,
        epss_feed_path: str | Path | None = None,
        kev_feed_path: str | Path | None = None,
        opencre_cache_path: str | Path | None = None,
    ) -> ParsedBundle:
        layout = WorkspaceLayout(root=Path(workspace_root).resolve())
        if not layout.root.is_dir():
            raise FileNotFoundError(f"workspace not found: {layout.root}")

        run_log = _logger.bind(workspace=str(layout.root))
        run_log.info("ingest_start")
        run_started = time.perf_counter()

        # Phase 1 - load (parsers turn files into entities; only SBOM/SPDX/OSV/
        # scanner loaders attach the dependency-related edges they emit natively).
        bundle = ParsedBundle()
        _timed("load_catalog", lambda: self._loader._load_catalog(layout, bundle))
        _timed("load_pipelines", lambda: self._loader._load_pipelines(layout, bundle))
        _timed("load_sarif", lambda: self._loader._load_sarif(layout, bundle))
        _timed("load_sboms", lambda: self._loader._load_sboms(layout, bundle))
        _timed("load_spdx", lambda: self._loader._load_spdx(layout, bundle))
        _timed("load_osv", lambda: self._loader._load_osv(layout, bundle))
        _timed("load_scanners", lambda: self._loader._load_scanners(layout, bundle))
        # Same place as in WorkspaceLoader.load(); validate and ingest only run this list.
        _timed(
            "warn_no_findings_sources",
            lambda: self._loader._warn_if_no_findings_source(layout, bundle),
        )
        _timed("load_vex", lambda: self._loader._load_vex(layout, bundle))

        # Phase 2 - vulnerability enrichment (EPSS, KEV) before controls so the
        # control-coverage rules see the final vulnerability shape.
        if epss_feed_path:
            _timed("enrich_epss", lambda: self._enrich_epss(Path(epss_feed_path), bundle))
        if kev_feed_path:
            _timed("enrich_kev", lambda: self._enrich_kev(Path(kev_feed_path), bundle))

        # Phase 3 - controls + OpenCRE enrichment + releases.
        _timed("load_controls", lambda: self._loader._load_controls(layout, bundle))
        if opencre_cache_path:
            _timed("enrich_opencre", lambda: self._enrich_opencre(Path(opencre_cache_path), bundle))
        _timed("load_releases", lambda: self._loader._load_releases(layout, bundle))

        # Phase 4 - derive cross-entity edges.
        _timed("derive_relationships", lambda: self._deriver.derive(bundle))

        # Phase 5 - non-fatal cross-reference checks.
        _timed("validate_integrity", lambda: self._integrity.validate(bundle))

        run_log.info(
            "ingest_done",
            duration_ms=int((time.perf_counter() - run_started) * 1000),
            entities=sum(bundle.counts().values()),
            issues=len(bundle.issues),
        )

        # Deterministic ordering for downstream consumers.
        bundle.relationships.sort(key=lambda r: r.id)
        return bundle

    # ------------------------------------------------------------------
    # Enrichment (offline feeds; opt-in)
    # ------------------------------------------------------------------

    def _enrich_epss(self, feed_path: Path, bundle: ParsedBundle) -> int:
        scores = load_epss_feed(feed_path)
        if not scores:
            return 0
        matched = 0
        unmatched_cves: list[str] = []
        for vuln in list(bundle.vulnerabilities):
            if not vuln.cve_id:
                continue
            cve = vuln.cve_id.upper()
            entry: EpssScore | None = scores.get(cve)
            if entry is None:
                unmatched_cves.append(cve)
                continue
            updated = vuln.model_copy(
                update={
                    "epss_score": entry.epss,
                    "epss_percentile": entry.percentile,
                    "epss_observed_at": entry.observed_at,
                }
            )
            bundle.replace_vulnerability(updated)
            matched += 1
        if unmatched_cves:
            _logger.info(
                "epss_feed_missing_cves",
                missing=len(unmatched_cves),
                sample=unmatched_cves[:5],
            )
        _logger.info("epss_enrichment", matched=matched, feed=str(feed_path))
        return matched

    def _enrich_kev(self, feed_path: Path, bundle: ParsedBundle) -> int:
        entries = load_kev_feed(feed_path)
        if not entries:
            return 0
        matched = 0
        for vuln in list(bundle.vulnerabilities):
            if not vuln.cve_id:
                continue
            entry: KevEntry | None = entries.get(vuln.cve_id.upper())
            if entry is None:
                continue
            updated = vuln.model_copy(
                update={
                    "kev_listed": True,
                    "kev_added_at": entry.added_at,
                    "kev_short_description": entry.short_description,
                    "kev_ransomware_use": entry.ransomware_use,
                }
            )
            bundle.replace_vulnerability(updated)
            matched += 1
        _logger.info("kev_enrichment", matched=matched, feed=str(feed_path))
        return matched

    def _enrich_opencre(self, cache_path: Path, bundle: ParsedBundle) -> int:
        catalog = load_opencre_cache(cache_path)
        if not catalog:
            return 0
        matched = 0
        for idx, control in enumerate(list(bundle.controls)):
            if not control.cre_id:
                continue
            entry = catalog.get(control.cre_id)
            if entry is None:
                continue
            merged = dict(control.framework_mappings)
            for fw, ids in entry.frameworks.items():
                existing = set(merged.get(fw, []))
                existing.update(ids)
                merged[fw] = sorted(existing)
            bundle.controls[idx] = control.model_copy(update={"framework_mappings": merged})
            matched += 1
        _logger.info("opencre_enrichment", matched=matched, feed=str(cache_path))
        return matched


__all__ = ["IngestService"]
