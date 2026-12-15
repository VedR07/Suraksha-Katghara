"""Refund-balance invariant: refunded_minor == sum(refunds) - sum(reversed refunds)."""

from __future__ import annotations

from anglers_guardrail.db.connections import audit_writer_conn, controller_conn, integrity_read_conn
from anglers_guardrail.domains.ecommerce.invariants import (
    RefundBalanceViolation,
    refund_balance_violations,
)
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from helpers import allow_refund, reverse_refund


def _violations(db):
    conn = integrity_read_conn(db)
    try:
        return refund_balance_violations(conn)
    finally:
        conn.close()


def test_invariant_holds_after_seed(db) -> None:
    assert _violations(db) == []


def test_invariant_holds_through_refunds_and_reversals(db) -> None:
    aw, ctl = audit_writer_conn(db), controller_conn(db)
    _, r1 = allow_refund(aw, ctl, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=500_000)
    allow_refund(aw, ctl, approval_id=F.APPROVAL_B, order_id=F.ORDER_B, amount=300_000)
    assert _violations(db) == []
    reverse_refund(aw, ctl, refund_id=r1, order_id=F.ORDER_A, amount=500_000)
    assert _violations(db) == []
    aw.close()
    ctl.close()


def test_invariant_detects_tampering_that_bypasses_triggers(db, raw) -> None:
    """Triggers are not tamper-proof: an unrestricted connection can drop them.
    The integrity check still detects the resulting inconsistency."""
    raw.execute("DROP TRIGGER orders_refunded_matches_ledger")
    raw.execute("UPDATE orders SET refunded_minor = 1234, version = version + 1 WHERE id = ?",
                (F.ORDER_A,))
    assert _violations(db) == [RefundBalanceViolation(F.ORDER_A, 1234, 0)]
