"""Shared fixtures: a fixed trusted clock and a freshly migrated, fixture-seeded database."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from anglers_guardrail.clock import FixedClock
from anglers_guardrail.db.migrate import migrate, migration_conn
from anglers_guardrail.db.seed import seed_database

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def clock() -> FixedClock:
    return FixedClock(NOW)


@pytest.fixture
def db(tmp_path: Path, clock: FixedClock) -> Path:
    path = tmp_path / "sandbox.db"
    migrate(path, clock=clock)
    seed_database(path, clock=clock, bulk=False)
    return path


@pytest.fixture
def raw(db: Path) -> Iterator:
    """Unrestricted connection, used only to set up states and to test DB-level rules."""
    conn = migration_conn(db)
    yield conn
    conn.close()
