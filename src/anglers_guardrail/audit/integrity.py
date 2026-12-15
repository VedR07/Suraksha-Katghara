"""Integrity checks over business ledgers and audit rows (run on integrity_read_conn).

Invariants (checked after every integration and race test, and by `angler integrity`):
  - every execution has an ALLOW write decision;
  - every ALLOW write decision has exactly one execution;
  - every decision has a run;
  - every consumed approval / change request was consumed by an ALLOW decision, and every
    consumed approval has exactly one refund made by that same decision;
  - every refund was made by an ALLOW decision;
  - every consumed change request has exactly one address history row for that customer, written
    by the same decision, and every history row was written by an ALLOW decision;
  - orders.refunded_minor equals refunds minus reversals.

INCOMPLETE runs: a pipeline_runs row with no decision, older than a minimum age.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from anglers_guardrail.clock import to_ts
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


_INVARIANT_SQL: dict[str, str] = {
    "EXECUTION_WITHOUT_ALLOW": """
        SELECT e.decision_id FROM executions AS e
        LEFT JOIN decisions AS d ON d.decision_id = e.decision_id
        WHERE d.final_verdict IS NOT 'ALLOW' OR d.effect IS NOT 'write'""",
    "ALLOW_WITHOUT_ONE_EXECUTION": """
        SELECT d.decision_id FROM decisions AS d
        WHERE d.final_verdict = 'ALLOW' AND d.effect = 'write'
          AND (SELECT count(*) FROM executions AS e WHERE e.decision_id = d.decision_id) <> 1""",
    "DECISION_WITHOUT_RUN": """
        SELECT d.decision_id FROM decisions AS d
        LEFT JOIN pipeline_runs AS r ON r.decision_id = d.decision_id
        WHERE r.decision_id IS NULL""",
    "CONSUMED_WITHOUT_ALLOW": """
        SELECT x.id FROM (SELECT id, used_by_decision_id FROM approvals WHERE used = 1
                          UNION ALL
                          SELECT id, used_by_decision_id FROM change_requests WHERE used = 1) AS x
        LEFT JOIN decisions AS d ON d.decision_id = x.used_by_decision_id
        WHERE d.final_verdict IS NOT 'ALLOW'""",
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
    # M7.5. A stored answer was returned for a request whose run has no decision (an answer to a
    # request still in progress is recorded as REQUEST_IN_PROGRESS and is not one).
    "DUPLICATE_WITHOUT_DECISION": """
        SELECT e.event_id FROM request_events AS e
        LEFT JOIN decisions AS d ON d.decision_id = e.original_decision_id
        WHERE e.kind = 'DUPLICATE_RETURNED' AND e.result <> 'REQUEST_IN_PROGRESS'
          AND d.decision_id IS NULL""",
    # The answer recorded for a duplicate is the reason code the original decision stored.
    "DUPLICATE_DISAGREES_WITH_DECISION": """
        SELECT e.event_id FROM request_events AS e
        JOIN decisions AS d ON d.decision_id = e.original_decision_id
        WHERE e.kind = 'DUPLICATE_RETURNED' AND e.result <> 'REQUEST_IN_PROGRESS'
          AND e.result <> d.reason_code""",
    # An event names the same request, actor and task as the run it points to.
    "EVENT_DISAGREES_WITH_RUN": """
        SELECT e.event_id FROM request_events AS e
        JOIN pipeline_runs AS r ON r.decision_id = e.original_decision_id
        WHERE r.request_id IS NOT e.request_id OR r.actor_id <> e.actor_id
           OR r.task_id IS NOT e.task_id""",
}


# Transitional (M7.6): every SQL invariant is still declared here. The ledger ones move to the
# domain pack in the step that makes the invariant registry pluggable.
CORE_INVARIANTS = tuple(InvariantSpec(name, sql=sql) for name, sql in _INVARIANT_SQL.items())


@dataclass(frozen=True)
class InvariantViolation:
    invariant: str
    record_id: str


def invariant_violations(conn: sqlite3.Connection) -> list[InvariantViolation]:
    """Every invariant violation, in a fixed order. Empty means all invariants hold."""
    out = [InvariantViolation(name, str(row[0]))
           for name, sql in _INVARIANT_SQL.items() for row in conn.execute(sql)]
    out += [InvariantViolation("REFUND_BALANCE", v.order_id)
            for v in refund_balance_violations(conn)]
    return out


def incomplete_runs(conn: sqlite3.Connection, *, now: datetime,
                    min_age: timedelta) -> list[str]:
    """Runs with no decision row that started at least `min_age` before `now`."""
    cutoff = to_ts(now - min_age)
    return [row[0] for row in conn.execute(
        "SELECT r.decision_id FROM pipeline_runs AS r "
        "LEFT JOIN decisions AS d ON d.decision_id = r.decision_id "
        "WHERE d.decision_id IS NULL AND r.started_at <= ? ORDER BY r.started_at, r.decision_id",
        (cutoff,))]
