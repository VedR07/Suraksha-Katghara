"""Schema triggers (tested on an unrestricted connection unless stated otherwise)."""

from __future__ import annotations

import pytest

from anglers_guardrail.db.connections import controller_conn
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from helpers import (
    TS,
    aborts,
    allow_address_update,
    allow_refund,
    consume,
    insert_decision,
    insert_execution,
    insert_request_event,
    insert_run,
    new_uuid,
    reverse_refund,
)

APPEND_ONLY = ["pipeline_runs", "decisions", "executions", "refunds", "refund_reversals",
               "customer_address_history", "request_events"]
NO_DELETE = ["actors", "actor_permissions", "customers", "orders", "approvals",
             "change_requests", "customer_messages"]


@pytest.fixture
def ledger(raw):
    """One executed refund and one reversal, so every append-only table has rows."""
    _, refund_id = allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A,
                                amount=100_000)
    reverse_refund(raw, raw, refund_id=refund_id, order_id=F.ORDER_A, amount=100_000)
    allow_address_update(raw, raw, customer_id=F.CUSTOMER_A, change_request_id=F.CRQ_A_VERIFIED)
    insert_request_event(raw)
    return raw


@pytest.mark.parametrize("table", APPEND_ONLY)
def test_append_only_tables_reject_update(ledger, table) -> None:
    col = "created_at" if table in ("refunds", "refund_reversals") else "recorded_at" if (
        table in ("customer_address_history", "request_events")) else (
        "started_at" if table == "pipeline_runs" else
        "decided_at" if table == "decisions" else "executed_at")
    aborts(ledger, f"UPDATE {table} SET {col} = ?", (TS,), "append-only")  # noqa: S608


@pytest.mark.parametrize("table", APPEND_ONLY)
def test_append_only_tables_reject_delete(ledger, table) -> None:
    aborts(ledger, f"DELETE FROM {table}", (), "append-only")  # noqa: S608


@pytest.mark.parametrize("table", NO_DELETE)
def test_business_tables_reject_delete(raw, table) -> None:
    aborts(raw, f"DELETE FROM {table}", (), "no deletes")  # noqa: S608


@pytest.mark.parametrize(("version_expr", "ok"), [
    ("version", False), ("version + 2", False), ("version - 1", False), ("version + 1", True),
])
def test_version_must_increment_by_exactly_one(raw, version_expr, ok) -> None:
    sql = f"UPDATE customers SET full_name = 'A. Verma', version = {version_expr} WHERE id = ?"
    if ok:
        raw.execute(sql, (F.CUSTOMER_A,))
    else:
        aborts(raw, sql, (F.CUSTOMER_A,), "version must increment")


def _used_approval(raw) -> str:
    allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=100_000)
    return F.APPROVAL_A


def test_used_approval_cannot_be_reassigned(raw) -> None:
    _used_approval(raw)
    other = new_uuid()
    insert_run(raw, other)
    insert_decision(raw, other)
    aborts(raw, "UPDATE approvals SET used_by_decision_id = ?, version = version + 1 "
                "WHERE id = ?", (other, F.APPROVAL_A), "locked")


@pytest.mark.parametrize("assignment", [
    "used = 0, used_at = NULL, used_by_decision_id = NULL",
    "expires_at = '2099-01-01T00:00:00Z'",
    "max_amount_minor = 1",
])
def test_used_approval_rejects_any_update(raw, assignment) -> None:
    _used_approval(raw)
    aborts(raw, f"UPDATE approvals SET {assignment}, version = version + 1 WHERE id = ?",  # noqa: S608
           (F.APPROVAL_A,), "locked")


def test_used_lock_also_applies_through_controller(db, raw) -> None:
    _used_approval(raw)
    ctl = controller_conn(db)
    other = new_uuid()
    insert_run(raw, other)
    insert_decision(raw, other)
    aborts(ctl, "UPDATE approvals SET used_by_decision_id = ?, version = version + 1 "
                "WHERE id = ?", (other, F.APPROVAL_A), "locked")
    ctl.close()


def test_used_change_request_rejects_any_update(raw) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did)
    consume(raw, "change_requests", F.CRQ_A_VERIFIED, did)
    other = new_uuid()
    insert_run(raw, other)
    insert_decision(raw, other)
    aborts(raw, "UPDATE change_requests SET used_by_decision_id = ?, version = version + 1 "
                "WHERE id = ?", (other, F.CRQ_A_VERIFIED), "locked")


def test_new_orders_start_unrefunded(raw) -> None:
    aborts(raw, "INSERT INTO orders (id, customer_id, currency, total_minor, refunded_minor, "
                "status, placed_at) VALUES ('ORD-55', ?, 'INR', 1000, 10, 'placed', ?)",
           (F.CUSTOMER_A, TS), "refunded_minor = 0")


def test_refunded_minor_cannot_increase_without_refund_row(raw) -> None:
    aborts(raw, "UPDATE orders SET refunded_minor = 100, version = version + 1 WHERE id = ?",
           (F.ORDER_A,), "refunds minus reversals")


def test_refunded_minor_cannot_decrease_without_reversal(raw) -> None:
    allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=100_000)
    aborts(raw, "UPDATE orders SET refunded_minor = 0, version = version + 1 WHERE id = ?",
           (F.ORDER_A,), "refunds minus reversals")


def test_refund_then_reversal_keeps_ledger_consistent(raw) -> None:
    _, refund_id = allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A,
                                amount=150_000)
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone()[0] == 150_000
    reverse_refund(raw, raw, refund_id=refund_id, order_id=F.ORDER_A, amount=150_000)
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone()[0] == 0


@pytest.mark.parametrize("case", ["unconsumed", "other_decision", "wrong_order", "over_max",
                                  "wrong_currency"])
def test_refund_requires_approval_consumed_by_same_decision(raw, case) -> None:
    did, other = new_uuid(), new_uuid()
    for d in (did, other):
        insert_run(raw, d)
        insert_decision(raw, d)
    order, amount, currency = F.ORDER_A, 100_000, "INR"
    if case != "unconsumed":
        consume(raw, "approvals", F.APPROVAL_A, other if case == "other_decision" else did)
    if case == "wrong_order":
        order = F.ORDER_B
    if case == "over_max":
        amount = 500_001
    if case == "wrong_currency":
        currency = "USD"
    aborts(raw, "INSERT INTO refunds (id, order_id, approval_id, currency, amount_minor, "
                "decision_id, created_at) VALUES ('RFD-4242', ?, ?, ?, ?, ?, ?)",
           (order, F.APPROVAL_A, currency, amount, did, TS), "consumed by the same decision")


@pytest.mark.parametrize(("routed", "effect", "tier"), [
    ("BLOCK", "write", 1), ("ESCALATE", "write", 2), ("REQUEST_EVIDENCE", "write", 1),
    ("ALLOW", "read", 0),
])
def test_execution_requires_allow_write_decision(raw, routed, effect, tier) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did, routed=routed, effect=effect, tier=tier)
    with pytest.raises(Exception, match="execution without ALLOW write decision"):
        insert_execution(raw, did, op="issue_refund", target=F.ORDER_A)


def test_execution_requires_existing_decision(raw) -> None:
    with pytest.raises(Exception, match="execution without ALLOW write decision"):
        insert_execution(raw, new_uuid(), op="issue_refund", target=F.ORDER_A)


def test_execution_after_rollback_downgrade_is_rejected(raw) -> None:
    did = new_uuid()
    insert_run(raw, did)
    insert_decision(raw, did, routed="ALLOW", final="BLOCK")
    with pytest.raises(Exception, match="execution without ALLOW write decision"):
        insert_execution(raw, did, op="issue_refund", target=F.ORDER_A)
