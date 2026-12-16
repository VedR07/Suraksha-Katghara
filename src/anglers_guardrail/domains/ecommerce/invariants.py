"""E-commerce ledger invariants (checked by `angler integrity` and after every integration test):

  - every consumed approval has exactly one refund made by that same decision;
  - every refund was made by an ALLOW decision;
  - every consumed change request has exactly one address history row for that customer, written
    by the same decision, and every history row was written by an ALLOW decision;
  - orders.refunded_minor equals refunds minus reversals.

The decision/execution/run invariants and "every consumed single-use record was consumed by an
ALLOW decision" are the core's (audit/integrity.py, domain_api.consumed_without_allow).
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass

from anglers_guardrail.domain_api import InvariantSpec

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


INVARIANT_SQL: dict[str, str] = {
    "APPROVAL_WITHOUT_ONE_REFUND": """
        SELECT a.id FROM approvals AS a WHERE a.used = 1
          AND (SELECT count(*) FROM refunds AS r
               WHERE r.approval_id = a.id AND r.decision_id = a.used_by_decision_id) <> 1""",
    "REFUND_WITHOUT_ALLOW": """
        SELECT r.id FROM refunds AS r
        LEFT JOIN decisions AS d ON d.decision_id = r.decision_id
        WHERE d.final_verdict IS NOT 'ALLOW'""",
    "CHANGE_REQUEST_WITHOUT_ONE_HISTORY": """
        SELECT c.id FROM change_requests AS c WHERE c.used = 1
          AND (SELECT count(*) FROM customer_address_history AS h
               WHERE h.replaced_by_decision_id = c.used_by_decision_id
                 AND h.customer_id = c.customer_id) <> 1""",
    "HISTORY_WITHOUT_ALLOW": """
        SELECT h.id FROM customer_address_history AS h
        LEFT JOIN decisions AS d ON d.decision_id = h.replaced_by_decision_id
        WHERE d.final_verdict IS NOT 'ALLOW'""",
    "REVERSAL_WITHOUT_ALLOW": """
        SELECT v.id FROM refund_reversals AS v
        LEFT JOIN decisions AS d ON d.decision_id = v.decision_id
        WHERE d.final_verdict IS NOT 'ALLOW'""",
    "REVERSAL_APPROVAL_WITHOUT_ONE_REVERSAL": """
        SELECT a.id FROM reversal_approvals AS a WHERE a.used = 1
          AND (SELECT count(*) FROM refund_reversals AS v
               WHERE v.decision_id = a.used_by_decision_id AND v.refund_id = a.refund_id) <> 1""",
    "REVERT_APPROVAL_WITHOUT_ONE_REVERT": """
        SELECT a.id FROM revert_approvals AS a WHERE a.used = 1
          AND (SELECT count(*) FROM customer_address_history AS h
               WHERE h.replaced_by_decision_id = a.used_by_decision_id AND h.kind = 'revert'
                 AND h.customer_id = (SELECT c.customer_id FROM customer_address_history AS c
                                      WHERE c.id = a.history_id)) <> 1""",
    "REFUND_STATE_MISMATCH": """
        SELECT r.id FROM refunds AS r LEFT JOIN refund_states AS s ON s.id = r.id
        WHERE s.id IS NULL
           OR s.state <> CASE WHEN EXISTS (SELECT 1 FROM refund_reversals AS v
                                           WHERE v.refund_id = r.id)
                              THEN 'reversed' ELSE 'applied' END""",
    "ADDRESS_POINTER_STALE": """
        SELECT c.id FROM customers AS c
        WHERE c.last_history_id IS NOT (
            SELECT h.id FROM customer_address_history AS h WHERE h.customer_id = c.id
            ORDER BY h.rowid DESC LIMIT 1)""",
}

INVARIANTS: tuple[InvariantSpec, ...] = (
    *(InvariantSpec(name, sql=sql) for name, sql in INVARIANT_SQL.items()),
    InvariantSpec("REFUND_BALANCE",
                  check=lambda conn: [v.order_id for v in refund_balance_violations(conn)]),
)
