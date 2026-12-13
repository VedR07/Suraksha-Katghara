"""Integrity checks over business ledgers and audit rows (run on integrity_read_conn).

M1 provides the refund-balance invariant. Decision/execution invariants and INCOMPLETE-run
detection are added with the audit writer in M4.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

_REFUND_BALANCE_SQL = """
SELECT o.id, o.refunded_minor, coalesce(l.net_minor, 0)
FROM orders AS o
LEFT JOIN (
    SELECT r.order_id AS order_id,
           sum(CASE WHEN v.id IS NULL THEN r.amount_minor ELSE 0 END) AS net_minor
    FROM refunds AS r
    LEFT JOIN refund_reversals AS v ON v.refund_id = r.id
    GROUP BY r.order_id
) AS l ON l.order_id = o.id
WHERE o.refunded_minor <> coalesce(l.net_minor, 0)
ORDER BY o.id
"""


@dataclass(frozen=True)
class RefundBalanceViolation:
    order_id: str
    refunded_minor: int
    ledger_net_minor: int


def refund_balance_violations(conn: sqlite3.Connection) -> list[RefundBalanceViolation]:
    """Orders whose refunded_minor differs from (sum of refunds - sum of reversed refunds)."""
    return [RefundBalanceViolation(*row) for row in conn.execute(_REFUND_BALANCE_SQL)]
