# Contributing to appsec-kg

Thanks for considering a contribution.

## Quick start

```bash
git clone https://github.com/lucashgrifoni/AppSec-Knowledge-Graph-Security-Posture-Mapper.git
cd appsec-knowledge-graph
python -m venv .venv
source .venv/bin/activate  # Windows: .\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
python -m pytest
python -m ruff check .
python -m ruff format --check .
```

## What we accept

- Bug fixes with regression tests.
- New parsers (catalog, SBOM, scanners) that ship with sample fixtures.
- New queries in the catalog (`src/appsec_kg/domain/query_definitions.py`).
- New scoring rules - must include `SCR-NNN` id and tests.
- Documentation improvements.

## What we ask

- Open an issue first for changes > 100 LoC.
- Keep commits small and conventional (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`).
- Add or update tests for every behavior change.
- Run `ruff check` and `ruff format` before pushing.
- Update `CHANGELOG.md` under `## [Unreleased]`.

## PR checklist

- [ ] Tests added or updated.
- [ ] `ruff check` and `ruff format --check` pass.
- [ ] `pytest` passes locally.
- [ ] CHANGELOG entry added.
- [ ] Docs updated when behavior or CLI changed.

## Code style

- Python 3.12+, type hints required.
- Pydantic for all serializable models with `extra="forbid"`.
- Provenance carried on every Entity and Relationship.
- No network calls in core paths.
- No secret data in fixtures.
