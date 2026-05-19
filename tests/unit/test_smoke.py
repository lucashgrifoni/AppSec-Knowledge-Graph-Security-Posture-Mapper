"""Smoke test: package imports and version is exposed."""

from __future__ import annotations

import appsec_kg
from appsec_kg.presentation.cli import app


def test_package_exposes_version() -> None:
    assert isinstance(appsec_kg.__version__, str)
    assert appsec_kg.__version__.count(".") == 2


def test_cli_app_is_importable() -> None:
    assert app is not None
