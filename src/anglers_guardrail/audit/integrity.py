"""Integrity checks over audit rows and ledgers (run on integrity_read_conn).

The core's invariants (checked after every integration and race test, and by `angler integrity`):
  - every execution has an ALLOW write decision;
  - every ALLOW write decision has exactly one execution;
  - every decision has a run;
  - every consumed single-use record was consumed by an ALLOW decision (generated from the
    declared consumables: domain_api.consumed_without_allow);
  - every duplicate answer points at a decision, with the reason code that decision stored, and
    every request event agrees with the run it points to.

The business ledger invariants belong to the domain packs (domains/<pack>/invariants.py).
`invariant_violations` runs the merged domain's list: core first, then the packs, in pack order.

INCOMPLETE runs: a pipeline_runs row with no decision, older than a minimum age.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta

from anglers_guardrail.clock import to_ts
from anglers_guardrail.domain_api import Domain, InvariantSpec, default_domain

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

CORE_INVARIANTS = tuple(InvariantSpec(name, sql=sql) for name, sql in _INVARIANT_SQL.items())


@dataclass(frozen=True)
class InvariantViolation:
    invariant: str
    record_id: str


def invariant_violations(conn: sqlite3.Connection,
                         domain: Domain | None = None) -> list[InvariantViolation]:
    """Every invariant violation, in a fixed order (the domain's invariant order). Empty means
    all invariants hold."""
    out: list[InvariantViolation] = []
    for spec in (default_domain() if domain is None else domain).invariants:
        ids = ([row[0] for row in conn.execute(spec.sql)] if spec.sql is not None
               else spec.check(conn))
        out += [InvariantViolation(spec.name, str(i)) for i in ids]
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
