"""Helpers for the trading-pack tests: a migrated database seeded with the trading fixture only."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from anglers_guardrail.clock import FixedClock
from anglers_guardrail.db.migrate import migrate, migration_conn
from anglers_guardrail.domains.trading.seed import Fixture as T
from anglers_guardrail.domains.trading.seed import seed_trading

__all__ = ["T", "cancel", "make_db", "order", "tdb", "tpipeline", "traw"]


def make_db(path: Path, clock: FixedClock) -> Path:
    migrate(path, clock=clock)
    seed_trading(path, clock=clock)
    return path


def order(instrument: str = T.INDEX, *, side: str = "buy", quantity: int = 10,
          limit_price_minor: int = 2_450_000, mandate: str | None = T.MANDATE_INDEX,
          **extra: object) -> str:
    body: dict[str, object] = {
        "op": "submit_order", "target_id": instrument,
        "params": {"side": side, "quantity": quantity, "limit_price_minor": limit_price_minor},
        "evidence_refs": {} if mandate is None else {"mandate_id": mandate}}
    body.update(extra)
    return json.dumps(body)


def cancel(order_id: str) -> str:
    return json.dumps({"op": "cancel_order", "target_id": order_id, "params": {},
                       "evidence_refs": {}})


@pytest.fixture
def tdb(tmp_path: Path, clock: FixedClock) -> Path:
    return make_db(tmp_path / "trading.db", clock)


@pytest.fixture
def traw(tdb: Path):
    conn = migration_conn(tdb)
    yield conn
    conn.close()


@pytest.fixture
def tpipeline(tdb: Path, clock: FixedClock):
    from anglers_guardrail.pipeline import Pipeline

    return Pipeline(tdb, clock=clock, busy_timeout_s=5.0, audit_backoff_s=0.01)

