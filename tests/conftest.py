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
from trading_support import tdb, tpipeline, traw  # noqa: F401 - fixtures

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
def _tasks_have_a_broad_scope(request, monkeypatch) -> None:
    """Writes need a declared task scope. Tests that are not about scopes get a broad one the
    first time a task is used (tests/scope_support.py). Tests marked `real_scope` get nothing and
    declare their own."""
    if request.node.get_closest_marker("real_scope"):
        return
    from anglers_guardrail.pipeline import Pipeline
    from scope_support import ensure_scope

    original = Pipeline.submit

    def submit(self, raw, *, actor_id, task_id, **kw):
        ensure_scope(self.db_path, task_id, raw)
        return original(self, raw, actor_id=actor_id, task_id=task_id, **kw)

    monkeypatch.setattr(Pipeline, "submit", submit)

    # open_session needs a scope (the product requires one); a test that is not about scopes
    # gets the broad one unless it names its own.
    from anglers_guardrail.service.server import Service
    from scope_support import broad_scope

    opener = Service.open_session

    def open_session(self, **kw):
        kw.setdefault("scope", broad_scope())
        return opener(self, **kw)

    monkeypatch.setattr(Service, "open_session", open_session)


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
