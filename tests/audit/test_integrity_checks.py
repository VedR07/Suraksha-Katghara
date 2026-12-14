"""Invariant and INCOMPLETE-run checks detect what they claim to."""

from __future__ import annotations

from datetime import timedelta

from anglers_guardrail.audit.integrity import incomplete_runs, invariant_violations
from anglers_guardrail.db.connections import integrity_read_conn
from conftest import NOW
from helpers import (
    allow_refund,
    consume,
    insert_address_history,
    insert_decision,
    insert_run,
    new_uuid,
)


def check(db):
    conn = integrity_read_conn(db)
    try:
        return invariant_violations(conn)
    finally:
        conn.close()


def test_clean_database_has_no_violations(db, raw) -> None:
    allow_refund(raw, raw, approval_id="APR-5001", order_id="ORD-1001", amount=1)
    assert check(db) == []


def test_approval_consumed_by_a_block_decision_is_flagged(db, raw) -> None:
    d = new_uuid()
    insert_run(raw, d)
    insert_decision(raw, d, routed="BLOCK")
    consume(raw, "approvals", "APR-5001", d)
    names = {(v.invariant, v.record_id) for v in check(db)}
    assert ("CONSUMED_WITHOUT_ALLOW", "APR-5001") in names
    assert ("APPROVAL_WITHOUT_ONE_REFUND", "APR-5001") in names


def test_allow_without_execution_is_flagged(db, raw) -> None:
    d = new_uuid()
    insert_run(raw, d)
    insert_decision(raw, d)  # ALLOW write, but nothing executed
    assert [(v.invariant, v.record_id) for v in check(db)] == [
        ("ALLOW_WITHOUT_ONE_EXECUTION", d)]


def test_consumed_change_request_without_history_is_flagged(db, raw) -> None:
    d = new_uuid()
    insert_run(raw, d)
    insert_decision(raw, d)
    consume(raw, "change_requests", "CRQ-7001", d)  # consumed, but no address was written
    assert ("CHANGE_REQUEST_WITHOUT_ONE_HISTORY", "CRQ-7001") in {
        (v.invariant, v.record_id) for v in check(db)}


def test_history_written_by_a_block_decision_is_flagged(db, raw) -> None:
    d = new_uuid()
    insert_run(raw, d)
    insert_decision(raw, d, routed="BLOCK")
    history = insert_address_history(raw, "CUS-4471", d)
    assert [(v.invariant, v.record_id) for v in check(db)] == [("HISTORY_WITHOUT_ALLOW", history)]


def test_balance_drift_is_flagged(db, raw) -> None:
    raw.execute("DROP TRIGGER orders_refunded_matches_ledger")
    raw.execute("UPDATE orders SET refunded_minor = 5, version = version + 1 WHERE id = 'ORD-1001'")
    assert [(v.invariant, v.record_id) for v in check(db)] == [("REFUND_BALANCE", "ORD-1001")]


def test_incomplete_minimum_age_boundary(db, raw) -> None:
    d = new_uuid()
    insert_run(raw, d)  # started at NOW (helpers.TS), no decision
    conn = integrity_read_conn(db)
    try:
        age = timedelta(seconds=60)
        assert incomplete_runs(conn, now=NOW + timedelta(seconds=59), min_age=age) == []
        assert incomplete_runs(conn, now=NOW + timedelta(seconds=60), min_age=age) == [d]
        assert incomplete_runs(conn, now=NOW + timedelta(seconds=61), min_age=age) == [d]
    finally:
        conn.close()


def test_decided_runs_are_never_incomplete(db, raw) -> None:
    d = new_uuid()
    insert_run(raw, d)
    insert_decision(raw, d, routed="BLOCK")
    conn = integrity_read_conn(db)
    try:
        assert incomplete_runs(conn, now=NOW + timedelta(days=1),
                               min_age=timedelta(seconds=0)) == []
    finally:
        conn.close()
