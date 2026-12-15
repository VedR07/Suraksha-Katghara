"""Shared fixtures: a fixed trusted clock and a freshly migrated, fixture-seeded database."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from demo_support import demo_app, demo_config, demo_dbs  # noqa: F401 - fixtures

from anglers_guardrail.clock import FixedClock
from anglers_guardrail.db.migrate import migrate, migration_conn
from anglers_guardrail.domains.ecommerce.seed import seed_database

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


@pytest.fixture
def pipeline(db: Path, clock: FixedClock):
    from anglers_guardrail.pipeline import Pipeline

    return Pipeline(db, clock=clock, busy_timeout_s=5.0, audit_backoff_s=0.01)


@pytest.fixture(autouse=True)
def _invariants_hold_after_each_pipeline_test(request) -> Iterator[None]:
    """Every integration test (tests/pipeline, service, agent, eval) ends with all
    ledger/audit invariants holding."""
    check = bool({"pipeline", "service", "agent", "eval"} & set(request.node.path.parts)) \
        and "db" in request.fixturenames
    db_path = request.getfixturevalue("db") if check else None
    yield
    if db_path is not None:
        from pipeline_support import assert_invariants

        assert_invariants(db_path)


@pytest.fixture
def service(pipeline):
    from anglers_guardrail.service.server import Service

    with Service(pipeline) as running:
        yield running
