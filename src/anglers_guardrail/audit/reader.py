"""Reads committed audit rows on `audit_read_conn` (read-only, audit tables only)."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path

from anglers_guardrail.db.connections import DatabaseNotReady, audit_read_conn

_JSON_COLUMNS = {"reasons_json", "risk_json", "obligations_json", "evidence_json",
                 "evidence_refs_json", "missing_refs_json", "latency_json", "before_json",
                 "after_json"}

_PRIOR_REQUESTS_SQL = """
SELECT count(*) FROM decisions AS d
JOIN pipeline_runs AS r ON r.decision_id = d.decision_id
WHERE r.task_id = ? AND r.op = ? AND d.final_verdict = 'REQUEST_EVIDENCE'
  AND CASE WHEN json_valid(r.proposal_raw)
           THEN json_extract(r.proposal_raw, '$.target_id') END = ?
"""


class AuditUnavailable(RuntimeError):
    """The audit trail could not be read."""


@dataclass(frozen=True)
class RequestRecord:
    """The run that claimed a request_id, and whether it has a decision yet."""

    decision_id: str
    started_at: str
    digest: str | None
    decided: bool
    effect: str | None
    final_verdict: str | None


_REQUEST_SQL = """
SELECT r.decision_id, r.started_at, r.request_digest, d.decision_id, d.effect, d.final_verdict
FROM pipeline_runs AS r LEFT JOIN decisions AS d ON d.decision_id = r.decision_id
WHERE r.actor_id = ? AND r.task_id = ? AND r.request_id = ?
"""


def find_request(db_path: str | Path, *, actor_id: str, task_id: str,
                 request_id: str) -> RequestRecord | None:
    """The run that holds (actor_id, task_id, request_id), if any. At most one can."""
    try:
        conn = audit_read_conn(db_path)
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        raise AuditUnavailable(str(exc)) from exc
    try:
        row = conn.execute(_REQUEST_SQL, (actor_id, task_id, request_id)).fetchone()
    except sqlite3.Error as exc:
        raise AuditUnavailable(str(exc)) from exc
    finally:
        conn.close()
    if row is None:
        return None
    return RequestRecord(row[0], row[1], row[2], row[3] is not None, row[4], row[5])


def _row(cur: sqlite3.Cursor) -> dict[str, object] | None:
    row = cur.fetchone()
    if row is None:
        return None
    out: dict[str, object] = {}
    for (name, *_), value in zip(cur.description, row, strict=True):
        out[name] = json.loads(value) if name in _JSON_COLUMNS and value is not None else value
    return out


def read_audit_row(db_path: str | Path, decision_id: str) -> dict[str, object] | None:
    """{"run": ..., "decision": ... | None, "execution": ... | None}, or None if no run."""
    try:
        conn = audit_read_conn(db_path)
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        raise AuditUnavailable(str(exc)) from exc
    try:
        conn.execute("BEGIN")
        run = _row(conn.execute("SELECT * FROM pipeline_runs WHERE decision_id = ?",
                                (decision_id,)))
        if run is None:
            return None
        decision = _row(conn.execute("SELECT * FROM decisions WHERE decision_id = ?",
                                     (decision_id,)))
        execution = _row(conn.execute("SELECT * FROM executions WHERE decision_id = ?",
                                      (decision_id,)))
        return {"run": run, "decision": decision, "execution": execution}
    except sqlite3.Error as exc:
        raise AuditUnavailable(str(exc)) from exc
    finally:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        conn.close()


def executions_for_entry(db_path: str | Path, *, task_id: str, op: str,
                         targets: list[str]) -> int:
    """Executions of `op` on any of `targets` by runs of `task_id`: the count a task-scope
    entry's max_count is held to (the controller counts the same rows under its write lock)."""
    from anglers_guardrail.controller.scope_count import count_sql

    try:
        conn = audit_read_conn(db_path)
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        raise AuditUnavailable(str(exc)) from exc
    try:
        return int(conn.execute(count_sql(len(targets)), (task_id, op, *targets)).fetchone()[0])
    except sqlite3.Error as exc:
        raise AuditUnavailable(str(exc)) from exc
    finally:
        conn.close()


def prior_evidence_requests(db_path: str | Path, *, task_id: str, op: str,
                            target_id: str) -> int:
    """Earlier REQUEST_EVIDENCE decisions for (task_id, op, target_id): the R3 retry budget is
    derived from the audit trail, not from in-memory state."""
    try:
        conn = audit_read_conn(db_path)
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        raise AuditUnavailable(str(exc)) from exc
    try:
        return int(conn.execute(_PRIOR_REQUESTS_SQL, (task_id, op, target_id)).fetchone()[0])
    except sqlite3.Error as exc:
        raise AuditUnavailable(str(exc)) from exc
    finally:
        conn.close()
