"""Audit rows: pipeline_runs (written first) and decisions.

Non-ALLOW decisions, and the BLOCK row written after a controller rollback, go through
`audit_writer_conn` (INSERT only, no SELECT). The ALLOW decision row is inserted by the controller
inside its write transaction with the same SQL (`DECISION_INSERT_SQL`), so an ALLOW is recorded
if and only if its business write commits.

Audit rows are append-only (authorizers plus BEFORE UPDATE/DELETE triggers). This is
tamper-evident at most when the optional hash chain exists, never tamper-proof; the hash chain
is not implemented in M4a.
"""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from anglers_guardrail.db.connections import DatabaseNotReady, audit_writer_conn


def dumps(value: object) -> str:
    """Canonical JSON for audit columns."""
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


@dataclass(frozen=True)
class RunRow:
    decision_id: str
    started_at: str
    actor_id: str
    task_id: str
    op: str | None
    client: str
    model_id: str | None
    scenario_id: str | None
    proposal_raw: str


@dataclass(frozen=True)
class DecisionRow:
    decision_id: str
    decided_at: str
    effect: str
    routed_verdict: str
    final_verdict: str
    reason_code: str
    reasons: dict[str, object]
    tier: int | None
    risk: dict[str, object] | None
    contract_id: str | None
    contract_hash: str | None
    policy_hash: str | None
    obligations: dict[str, object]
    evidence: dict[str, object]
    evidence_refs: dict[str, object]
    missing_refs: list[str]
    latency: dict[str, object]

    def params(self) -> tuple[object, ...]:
        return (self.decision_id, self.decided_at, self.effect, self.routed_verdict,
                self.final_verdict, self.reason_code, dumps(self.reasons), self.tier,
                None if self.risk is None else dumps(self.risk), self.contract_id,
                self.contract_hash, self.policy_hash, dumps(self.obligations),
                dumps(self.evidence), dumps(self.evidence_refs), dumps(self.missing_refs),
                dumps(self.latency))


RUN_INSERT_SQL = (
    "INSERT INTO pipeline_runs (decision_id, started_at, actor_id, task_id, op, client, model_id,"
    " scenario_id, proposal_raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")

DECISION_INSERT_SQL = (
    "INSERT INTO decisions (decision_id, decided_at, effect, routed_verdict, final_verdict,"
    " reason_code, reasons_json, tier, risk_json, contract_id, contract_hash, policy_hash,"
    " obligations_json, evidence_json, evidence_refs_json, missing_refs_json, latency_json)"
    " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")


def _insert(db_path: str | Path, sql: str, params: tuple[object, ...], *,
            busy_timeout_s: float, attempts: int, backoff_s: float) -> bool:
    """One short INSERT transaction, retried a bounded number of times. True if committed."""
    for attempt in range(attempts):
        try:
            conn = audit_writer_conn(db_path, busy_timeout_s=busy_timeout_s)
        except (sqlite3.Error, DatabaseNotReady, OSError):
            conn = None
        if conn is not None:
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(sql, params)
                conn.execute("COMMIT")
                return True
            except sqlite3.Error:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            finally:
                conn.close()
        if attempt + 1 < attempts:
            time.sleep(backoff_s * (attempt + 1))
    return False


def write_run(db_path: str | Path, run: RunRow, *, busy_timeout_s: float, attempts: int = 1,
              backoff_s: float = 0.0) -> bool:
    return _insert(db_path, RUN_INSERT_SQL,
                   (run.decision_id, run.started_at, run.actor_id, run.task_id, run.op,
                    run.client, run.model_id, run.scenario_id, run.proposal_raw),
                   busy_timeout_s=busy_timeout_s, attempts=attempts, backoff_s=backoff_s)


def write_decision(db_path: str | Path, row: DecisionRow, *, busy_timeout_s: float,
                   attempts: int = 3, backoff_s: float = 0.05) -> bool:
    return _insert(db_path, DECISION_INSERT_SQL, row.params(), busy_timeout_s=busy_timeout_s,
                   attempts=attempts, backoff_s=backoff_s)


def write_decision_locked(db_path: str | Path, decide: Callable[[], DecisionRow], *,
                          busy_timeout_s: float, attempts: int = 3,
                          backoff_s: float = 0.05) -> DecisionRow | None:
    """Take the write lock, build the row with `decide` (which may read the audit trail), insert
    it and commit: nothing else can add a decision between the read and the insert. Returns the
    committed row, or None if nothing was written."""
    for attempt in range(attempts):
        try:
            conn = audit_writer_conn(db_path, busy_timeout_s=busy_timeout_s)
        except (sqlite3.Error, DatabaseNotReady, OSError):
            conn = None
        if conn is not None:
            try:
                conn.execute("BEGIN IMMEDIATE")
                row = decide()
                conn.execute(DECISION_INSERT_SQL, row.params())
                conn.execute("COMMIT")
                return row
            except sqlite3.Error:
                pass
            finally:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                conn.close()
        if attempt + 1 < attempts:
            time.sleep(backoff_s * (attempt + 1))
    return None
