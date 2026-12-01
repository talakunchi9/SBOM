"""Pytest session guard: always isolate tests to the dedicated sbom_test database."""

from __future__ import annotations

import os
from urllib.parse import urlparse, urlunparse

import pytest


def _derive_test_dsn() -> str:
    explicit = os.environ.get("TEST_DATABASE_URL", "").strip()
    if explicit and not explicit.rstrip("/").endswith("/local-SBOM"):
        return explicit
    base = os.environ.get("DATABASE_URL", "").strip() or "postgresql://postgres:Abhi369@127.0.0.1:5432/sbom_test"
    parsed = urlparse(base)
    return urlunparse(parsed._replace(path="/sbom_test"))


def pytest_configure(config) -> None:
    """Force DATABASE_URL and TEST_DATABASE_URL to sbom_test so local-SBOM is never modified."""
    test_dsn = _derive_test_dsn()
    os.environ["TEST_DATABASE_URL"] = test_dsn
    os.environ["DATABASE_URL"] = test_dsn

    from app.core.config import load

    loaded_dsn = load().database_url
    if loaded_dsn.rstrip("/").endswith("/local-SBOM"):
        raise pytest.UsageError(
            f"Refusing to run pytest against development database: {loaded_dsn}"
        )
