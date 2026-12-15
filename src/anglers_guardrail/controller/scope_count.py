"""max_count of a task-scope entry: how many times one task may run the entry's write.

The count comes from the audit trail: executions (one per executed ALLOW) joined to their run's
task_id, for the entry's operation and targets. The controller counts and inserts the new
execution under one BEGIN IMMEDIATE, so parallel requests cannot both see "one left". Entry
totals: an entry with several targets and max_count 2 allows two executions across all its
targets together (the scope an operator writes per entry is the unit; the evaluation harness
emits one entry per requested write).

The helpers here are pure except `executed_count`, which takes a connection the caller opened.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping

from anglers_guardrail.asec.contracts import SCOPE_EVIDENCE
from anglers_guardrail.schemas.evidence import EvidenceBundle
from anglers_guardrail.schemas.proposal import Proposal
from anglers_guardrail.schemas.scope import ScopeEntry, ScopeInvalid, TaskScope, parse_scope

COUNT_CHECK = "task_scope_count"
COUNT_REASON = "TASK_SCOPE_COUNT"
_COUNT_SQL = (
    "SELECT count(*) FROM executions AS e JOIN pipeline_runs AS r ON r.decision_id = e.decision_id"
    " WHERE r.task_id = ? AND e.op = ? AND e.target_id IN ({marks})")  # noqa: S608


def count_sql(n_targets: int) -> str:
    return _COUNT_SQL.format(marks=", ".join("?" * n_targets))


def count_params(task_id: str, entry: ScopeEntry) -> tuple[str, ...]:
    return (task_id, entry.op, *entry.targets)


def executed_count(conn: sqlite3.Connection, task_id: str, entry: ScopeEntry) -> int:
    return int(conn.execute(count_sql(len(entry.targets)), count_params(task_id, entry))
               .fetchone()[0])


def scope_of(bundle: EvidenceBundle) -> TaskScope | None:
    """The scope in an evidence bundle (None when the contract has no scope entry)."""
    record = bundle.records.get(SCOPE_EVIDENCE)
    if record is None:
        return None
    if not record.found or record.row is None:
        raise ScopeInvalid("the task scope record was not found")
    return parse_scope(record.row["scope_json"])


def matching_entries(scope: TaskScope, proposal: Proposal) -> list[ScopeEntry]:
    """Entries naming the proposal's operation and target whose limits it meets: the entries the
    scope predicate accepted it by."""
    params: Mapping[str, object] = proposal.params.model_dump()
    refs = {k: v for k, v in proposal.evidence_refs.model_dump().items() if v is not None}
    return [e for e in scope.writes
            if e.op == proposal.op and proposal.target_id in e.targets
            and e.limit_problem(params) is None and e.ref_problem(refs) is None]


def exhausted(entries: list[ScopeEntry], executed: list[int]) -> dict[str, object] | None:
    """None if some matching entry still has a run left, else the detail of the failure: the
    entry with the largest max_count (the first among equals)."""
    if not entries or len(entries) != len(executed):
        return {"failed_check": COUNT_CHECK, "detail": "no matching scope entry"}
    if any(n < e.max_count for e, n in zip(entries, executed, strict=True)):
        return None
    best = max(range(len(entries)), key=lambda i: (entries[i].max_count, -i))
    entry = entries[best]
    return {"failed_check": COUNT_CHECK, "op": entry.op, "targets": sorted(entry.targets),
            "executed": executed[best], "max_count": entry.max_count}
