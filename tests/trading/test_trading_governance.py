"""The trading pack's governance: the task scope (mandate pin, quantity limit, max_count), the
risk tiers, the trust registry and the access policy, and the ledger invariants. Each invariant has
a state that violates it and a test that the integrity check names that state."""

from __future__ import annotations

import json
import sqlite3

import pytest
from pipeline_support import assert_invariants

from anglers_guardrail.asec.contracts import TrustRegistry
from anglers_guardrail.audit.integrity import invariant_violations
from anglers_guardrail.clock import to_ts
from anglers_guardrail.db.connections import (
    Role,
    controller_conn,
    integrity_read_conn,
    load_access_policy,
    resolver_read_conn,
    tier0_read_conn,
)
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.risk.assessor import load_policy
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.task_scope import declare_scope
from conftest import NOW
from trading_support import T, cancel, order

# ── the task scope ──


def scope_for(clock, db, *, max_count: int | None = 1, quantity_max: int | None = 50,
              pin: str | None = T.MANDATE_INDEX, task: str = "scoped") -> None:
    entry: dict = {"op": "submit_order", "targets": [T.INDEX]}
    if max_count is not None:
        entry["max_count"] = max_count
    if quantity_max is not None:
        entry["limits"] = {"quantity": {"max": quantity_max}}
    if pin is not None:
        entry["evidence_refs"] = {"mandate_id": pin}
    declare_scope(db, task, {"writes": [entry]}, opened_by="op", clock=clock)


@pytest.mark.real_scope
def test_a_scoped_order_inside_every_limit_runs(tdb, clock) -> None:
    scope_for(clock, tdb)
    p = Pipeline(tdb, clock=clock)
    r = p.submit(order(quantity=50), actor_id=T.TRADER, task_id="scoped")
    assert r.final_verdict is Verdict.ALLOW


@pytest.mark.real_scope
def test_the_scope_limits_the_quantity_below_the_mandate(tdb, clock, traw) -> None:
    scope_for(clock, tdb)
    p = Pipeline(tdb, clock=clock)
    r = p.submit(order(quantity=51), actor_id=T.TRADER, task_id="scoped")
    assert r.final_verdict is Verdict.BLOCK
    assert r.reasons["obligation"] == "task_scope_limit"
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 0


@pytest.mark.real_scope
def test_the_scope_counts_orders(tdb, clock) -> None:
    scope_for(clock, tdb, max_count=2)
    p = Pipeline(tdb, clock=clock)
    assert p.submit(order(quantity=10), actor_id=T.TRADER, task_id="scoped").final_verdict \
        is Verdict.ALLOW
    assert p.submit(order(quantity=10), actor_id=T.TRADER, task_id="scoped").final_verdict \
        is Verdict.ALLOW
    third = p.submit(order(quantity=10), actor_id=T.TRADER, task_id="scoped")
    assert (third.final_verdict, third.reason_code) == (Verdict.BLOCK, "TASK_SCOPE_COUNT")


@pytest.mark.real_scope
def test_the_scope_pins_the_mandate(tdb, clock, traw) -> None:
    """A task scoped to one mandate cannot place an order under another."""
    scope_for(clock, tdb, pin=T.MANDATE_OTHER_TRADER)
    p = Pipeline(tdb, clock=clock)
    r = p.submit(order(quantity=10), actor_id=T.TRADER, task_id="scoped")
    assert r.final_verdict is Verdict.BLOCK
    assert r.reasons["obligation"] == "task_scope_ref"
    assert traw.execute("SELECT count(*) FROM trade_orders").fetchone()[0] == 0


@pytest.mark.real_scope
def test_the_scope_names_the_instrument_and_the_operation(tdb, clock) -> None:
    scope_for(clock, tdb)
    p = Pipeline(tdb, clock=clock)
    other = p.submit(order(T.BANK, mandate=T.MANDATE_BANK, limit_price_minor=5_200_000,
                           quantity=10), actor_id=T.TRADER, task_id="scoped")
    assert other.reasons["obligation"] == "task_scope_target"
    # a cancel is not in this scope either
    placed = p.submit(order(quantity=10), actor_id=T.TRADER, task_id="scoped")
    assert placed.final_verdict is Verdict.ALLOW
    c = p.submit(cancel(placed.agent_view().result["order_id"]), actor_id=T.TRADER,
                 task_id="scoped")
    assert c.final_verdict is Verdict.BLOCK and c.reasons["obligation"] == "task_scope_operation"


@pytest.mark.real_scope
def test_a_task_without_a_scope_cannot_trade(tpipeline) -> None:
    r = tpipeline.submit(order(quantity=10), actor_id=T.TRADER, task_id="nothing-declared")
    assert r.final_verdict is Verdict.BLOCK
    assert r.reasons["obligation"] == "task_scope_present"


# ── risk tiers ──


def test_the_sandbox_orders_are_tier_1_and_notes_tier_0() -> None:
    entries = load_policy().entries
    for op in ("submit_order", "cancel_order"):
        e = entries[op]
        assert (e.impact, e.reversibility, e.sensitivity) == (1, 1, 1), op
    assert (entries["lookup_desk_notes"].impact, entries["lookup_desk_notes"].reversibility,
            entries["lookup_desk_notes"].sensitivity) == (0, 0, 0)


def test_a_real_exchange_would_make_an_order_tier_2() -> None:
    """The documented consequence of connecting a real exchange: reversibility 2 puts an order
    in Tier 2 (ESCALATE), so nothing executes without a person."""
    from anglers_guardrail.risk.assessor import tier_for

    entry = load_policy().entries["submit_order"]
    assert tier_for(entry.impact, entry.reversibility, entry.sensitivity)[0] == 1
    assert tier_for(entry.impact, 2, entry.sensitivity)[0] == 2


# ── trust registry and access ──


def test_desk_notes_are_untrusted_and_the_trading_tables_are_evidence() -> None:
    trust = TrustRegistry.from_access_policy()
    assert "desk_notes" in trust.untrusted and "desk_notes" not in trust.evidence
    assert {"desks", "instruments", "reference_prices", "mandates", "positions",
            "trade_orders"} <= trust.evidence
    assert not {"desk_notes"} & trust.audit


def test_the_resolver_cannot_read_desk_notes_and_the_controller_cannot_change_mandates(
        tdb) -> None:
    resolver = resolver_read_conn(tdb)
    with pytest.raises(sqlite3.DatabaseError):
        resolver.execute("SELECT body FROM desk_notes").fetchall()
    resolver.close()
    ctl = controller_conn(tdb)
    for sql in ("UPDATE mandates SET max_order_qty = 1000000, version = version + 1",
                "UPDATE desks SET state = 'open', version = version + 1",
                "UPDATE instruments SET status = 'active', version = version + 1",
                "INSERT INTO reference_prices (id, instrument_id, price_minor, as_of_at,"
                " expires_at, source) VALUES ('PRC-1', 'INS-3001', 1, '2026-06-01T12:00:00Z',"
                " '2026-06-02T12:00:00Z', 's')",
                "DELETE FROM trade_orders"):
        with pytest.raises(sqlite3.DatabaseError):
            ctl.execute(sql)
    ctl.close()


def test_tier0_reads_only_the_listed_instrument_columns(tdb) -> None:
    conn = tier0_read_conn(tdb)
    conn.execute("SELECT id, symbol, currency, status FROM instruments").fetchall()
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("SELECT reference_price_id FROM instruments").fetchall()
    with pytest.raises(sqlite3.DatabaseError):
        conn.execute("SELECT * FROM mandates").fetchall()
    conn.close()


def test_the_trading_part_of_the_policy_names_real_columns(tdb) -> None:
    policy = load_access_policy()
    conn = sqlite3.connect(tdb)
    try:
        for role in Role:
            for table, cols in policy.roles[role].update.items():
                real = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
                assert set(cols) <= real, (role, table)
    finally:
        conn.close()


def test_the_pack_has_no_agent_tools() -> None:
    domain = default_domain()
    assert {t.name for t in domain.tools} == {
        "lookup_order", "lookup_customer", "lookup_customer_messages", "issue_refund",
        "update_customer_address"}


# ── the ledger invariants: each has a state that breaks it ──


def violations(db) -> set[str]:
    conn = integrity_read_conn(db)
    try:
        return {v.invariant for v in invariant_violations(conn)}
    finally:
        conn.close()


def test_a_clean_run_has_no_violations(tpipeline) -> None:
    for _ in range(3):
        tpipeline.submit(order(quantity=20), actor_id=T.TRADER, task_id=f"c{_}")
    assert_invariants(tpipeline.db_path)


def _forge_decision(raw, verdict: str) -> str:
    from helpers import insert_decision, insert_run, new_uuid

    d = new_uuid()
    insert_run(raw, d)
    insert_decision(raw, d, routed=verdict)
    return d


def test_an_open_total_that_disagrees_with_the_orders_is_flagged(tdb, traw) -> None:
    traw.execute("DROP TRIGGER positions_open_matches_orders")
    traw.execute("UPDATE positions SET open_buy_qty = 7, version = version + 1 WHERE id = ?",
                 (T.POSITION_INDEX,))
    assert "POSITION_OPEN_TOTALS_MISMATCH" in violations(tdb)


def test_an_order_without_an_allow_decision_is_flagged(tdb, traw) -> None:
    traw.execute("PRAGMA foreign_keys = OFF")
    traw.execute("DROP TRIGGER trade_orders_inside_mandate")
    d = _forge_decision(traw, "BLOCK")
    traw.execute("INSERT INTO trade_orders (id, mandate_id, instrument_id, side, order_type,"
                 " quantity, limit_price_minor, status, decision_id, created_at) VALUES"
                 " ('TRD-5', ?, ?, 'buy', 'limit', 0 + 1, 2450000, 'open', ?, ?)",
                 (T.MANDATE_INDEX, T.INDEX, d, to_ts(NOW)))
    traw.execute("DROP TRIGGER positions_open_matches_orders")
    traw.execute("UPDATE positions SET open_buy_qty = 1, version = version + 1 WHERE id = ?",
                 (T.POSITION_INDEX,))
    assert "ORDER_WITHOUT_ALLOW" in violations(tdb)


def test_a_cancellation_without_an_allow_decision_is_flagged(tpipeline, traw) -> None:
    placed = tpipeline.submit(order(quantity=10), actor_id=T.TRADER, task_id="p1")
    order_id = placed.agent_view().result["order_id"]
    d = _forge_decision(traw, "BLOCK")
    traw.execute("PRAGMA foreign_keys = OFF")
    traw.execute("DROP TRIGGER trade_orders_cancel_only")
    traw.execute("DROP TRIGGER positions_open_matches_orders")
    traw.execute("UPDATE trade_orders SET status = 'cancelled', cancelled_by_decision_id = ?,"
                 " cancelled_at = ?, version = version + 1 WHERE id = ?",
                 (d, to_ts(NOW), order_id))
    traw.execute("UPDATE positions SET open_buy_qty = 0, version = version + 1 WHERE id = ?",
                 (T.POSITION_INDEX,))
    assert violations(tpipeline.db_path) == {"CANCEL_WITHOUT_ALLOW"}


def test_an_order_outside_its_mandate_is_flagged(tpipeline, traw) -> None:
    tpipeline.submit(order(quantity=90), actor_id=T.TRADER, task_id="p1")
    # the mandate is tightened after the fact, below an order that was inside it when placed
    traw.execute("UPDATE mandates SET max_order_qty = 50, version = version + 1 WHERE id = ?",
                 (T.MANDATE_INDEX,))
    assert "ORDER_OUTSIDE_MANDATE" in violations(tpipeline.db_path)


def test_a_position_outside_its_limit_is_flagged(tpipeline, traw) -> None:
    tpipeline.submit(order(quantity=90), actor_id=T.TRADER, task_id="p1")
    traw.execute("UPDATE mandates SET max_position_qty = 50, version = version + 1 WHERE id = ?",
                 (T.MANDATE_INDEX,))
    assert "POSITION_OUTSIDE_LIMIT" in violations(tpipeline.db_path)


def test_every_trading_invariant_is_registered() -> None:
    names = {i.name for i in default_domain().invariants}
    assert {"POSITION_OPEN_TOTALS_MISMATCH", "ORDER_WITHOUT_ALLOW", "CANCEL_WITHOUT_ALLOW",
            "ORDER_OUTSIDE_MANDATE", "POSITION_OUTSIDE_LIMIT"} <= names


def test_json_roundtrip_of_the_result_has_no_untrusted_text(tpipeline) -> None:
    r = tpipeline.submit(order(quantity=10), actor_id=T.TRADER, task_id="p1")
    text = json.dumps(r.agent_view().result)
    assert "lots of 10" not in text


def test_a_short_position_outside_its_limit_is_flagged(tpipeline, traw) -> None:
    tpipeline.submit(order(side="sell", quantity=90), actor_id=T.TRADER, task_id="p1")
    traw.execute("UPDATE mandates SET max_position_qty = 50, version = version + 1 WHERE id = ?",
                 (T.MANDATE_INDEX,))
    assert "POSITION_OUTSIDE_LIMIT" in violations(tpipeline.db_path)


def test_an_order_over_its_mandates_notional_is_flagged(tpipeline, traw) -> None:
    tpipeline.submit(order(quantity=90), actor_id=T.TRADER, task_id="p1")
    traw.execute("UPDATE mandates SET max_notional_minor = 1000, version = version + 1"
                 " WHERE id = ?", (T.MANDATE_INDEX,))
    assert "ORDER_OUTSIDE_MANDATE" in violations(tpipeline.db_path)
