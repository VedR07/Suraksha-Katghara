"""The ALLOW transaction. The controller holds the only business-write credential
(`controller_conn`) and runs, in one transaction:

  C1  open controller_conn                                  -> CONTROLLER_UNAVAILABLE
  C2  BEGIN IMMEDIATE (write lock)                          -> DB_BUSY
  C3  re-read every evidence record under the lock          -> DB_BUSY | RECHECK_ERROR
  C4  fresh trusted-clock reading
  C5  re-run the engine on the re-read evidence             -> RECHECK_ERROR
  C6  read_set and re-run check (controller/recheck.py)     -> APPROVAL_CONSUMED |
                                                               STALE_EVIDENCE | EXPIRED_AT_COMMIT
  C6b the task's max_count, counted under the lock           -> TASK_SCOPE_COUNT
                                                               (controller/scope_count.py)
  C7  consume the approval/change request (used=0, version) -> APPROVAL_CONSUMED
  C8  executor business write (trusted values)              -> STALE_EVIDENCE |
                                                               EXECUTION_REJECTED
  C9  INSERT the ALLOW decision row                         -> AUDIT_WRITE_FAILED
  C10 INSERT the executions row                             -> AUDIT_WRITE_FAILED
  C11 COMMIT                                                -> DB_BUSY | COMMIT_FAILED

Any failure rolls the whole transaction back; the caller then records routed=ALLOW,
final=BLOCK with the reason through the audit writer. A crash leaves no business change and no
decision row (the run is INCOMPLETE).

`_checkpoint` is a no-op called between steps. Tests patch it to inject faults; nothing in the
package refers to it from outside this module and nothing can switch it on (enforced by tests).
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from anglers_guardrail.asec.contracts import Contract
from anglers_guardrail.asec.engine import AsecOutcome, EngineResult, evaluate
from anglers_guardrail.asec.predicates import EvalContext
from anglers_guardrail.asec.verify import AsecResult
from anglers_guardrail.audit.writer import DECISION_INSERT_SQL, DecisionRow, dumps
from anglers_guardrail.clock import Clock, to_ts
from anglers_guardrail.controller.executors import StaleWrite
from anglers_guardrail.controller.recheck import recheck
from anglers_guardrail.controller.scope_count import (
    COUNT_CHECK,
    COUNT_REASON,
    executed_count,
    exhausted,
    matching_entries,
    scope_of,
)
from anglers_guardrail.db.connections import DatabaseNotReady, controller_conn
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.evidence.resolver import ResolverError, read_evidence
from anglers_guardrail.schemas.evidence import EvidenceBundle, EvidenceRecord
from anglers_guardrail.schemas.proposal import Proposal
from anglers_guardrail.schemas.result import ExecutionRecord
from anglers_guardrail.schemas.scope import ScopeInvalid

ALLOWED = "ALL_OBLIGATIONS_PASSED"


def _checkpoint(stage: str) -> None:
    """No-op between transaction steps (fault-injection point for tests only)."""


def _is_busy(exc: sqlite3.Error) -> bool:
    return getattr(exc, "sqlite_errorcode", None) in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED)


class _Rollback(Exception):
    def __init__(self, reason: str, detail: dict[str, object] | None = None) -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail or {}


@dataclass(frozen=True)
class CommitOutcome:
    committed: bool
    reason_code: str  # ALL_OBLIGATIONS_PASSED, or the rollback reason
    detail: dict[str, object] = field(default_factory=dict)
    engine: EngineResult | None = None  # commit-time re-run
    evidence: EvidenceBundle | None = None  # commit-time re-read
    execution: ExecutionRecord | None = None
    decided_at: str | None = None


# (engine, evidence, decided_at) -> the ALLOW decision row inserted inside the transaction.
DecisionFactory = Callable[[EngineResult, EvidenceBundle, str], DecisionRow]


def _consume(conn: sqlite3.Connection, table: str, record: EvidenceRecord, decision_id: str,
             decided_at: str) -> None:
    if table not in default_domain().consumables:
        raise _Rollback("EXECUTION_REJECTED", {"detail": f"{table} is not consumable"})
    cur = conn.execute(
        f"UPDATE {table} SET used = 1, used_at = ?, used_by_decision_id = ?,"  # noqa: S608
        " version = version + 1 WHERE id = ? AND used = 0 AND version = ?",
        (decided_at, decision_id, record.key, record.row["version"]))
    if cur.rowcount != 1:
        raise _Rollback("APPROVAL_CONSUMED", {"detail": f"{table} {record.key} not consumable"})


def _check_scope_count(conn: sqlite3.Connection, bundle: EvidenceBundle, proposal: Proposal,
                       task_id: str | None) -> None:
    """The task's max_count, counted under the write lock the transaction already holds, so the
    execution inserted below cannot be raced by a parallel request (C6b)."""
    try:
        scope = scope_of(bundle)
    except ScopeInvalid as exc:
        raise _Rollback("RECHECK_ERROR", {"error": str(exc)}) from exc
    if scope is None:  # a contract without core scope rules (replaying an old version only)
        return
    entries = matching_entries(scope, proposal)
    if task_id is None:
        raise _Rollback(COUNT_REASON, {"failed_check": COUNT_CHECK, "detail": "no task id"})
    problem = exhausted(entries, [executed_count(conn, task_id, e) for e in entries])
    if problem is not None:
        raise _Rollback(COUNT_REASON, problem)


def commit_allow(*, db_path: str | Path, contract: Contract, proposal: Proposal, actor_id: str,
                 task_id: str | None, decision_id: str, verified: AsecResult, clock: Clock,
                 make_decision: DecisionFactory, busy_timeout_s: float) -> CommitOutcome:
    """Run the ALLOW transaction for a proposal the router allowed. Never raises."""
    executors = default_domain().executors
    if (verified.outcome is not AsecOutcome.PASS or verified.evidence is None
            or contract.operation not in executors or proposal.op != contract.operation):
        return CommitOutcome(False, "CONTROLLER_PRECONDITION")
    spec, executor = executors[contract.operation]
    stage = "open"
    engine: EngineResult | None = None
    bundle: EvidenceBundle | None = None
    try:
        _checkpoint("before_begin")
        conn = controller_conn(db_path, busy_timeout_s=busy_timeout_s)
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        return CommitOutcome(False, "CONTROLLER_UNAVAILABLE", {"error": type(exc).__name__})
    try:
        try:
            stage = "begin"
            try:
                conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise _Rollback("DB_BUSY" if _is_busy(exc) else "DB_ERROR",
                                {"error": str(exc)}) from exc
            _checkpoint("after_begin")
            stage = "reread"
            try:
                bundle = read_evidence(conn, contract, proposal, actor_id=actor_id,
                                       task_id=task_id)
            except ResolverError as exc:
                raise _Rollback("DB_BUSY" if exc.busy else "RECHECK_ERROR",
                                {"error": str(exc)}) from exc
            _checkpoint("after_reread")
            stage = "rerun"
            now = clock.now()
            decided_at = to_ts(now)
            try:
                engine = evaluate(contract, proposal, bundle, EvalContext(now))
            except Exception as exc:  # an engine bug must fail closed
                raise _Rollback("RECHECK_ERROR", {"error": type(exc).__name__}) from exc
            _checkpoint("after_rerun")
            reason, detail = recheck(contract, verified.evidence, bundle, engine)
            if reason is not None:
                raise _Rollback(reason, detail)
            stage = "scope_count"
            _check_scope_count(conn, bundle, proposal, task_id)
            stage = "consume"
            if contract.consumes is not None:
                _consume(conn, contract.evidence[contract.consumes].table,
                         bundle.records[contract.consumes], decision_id, decided_at)
            _checkpoint("after_consume")
            stage = "business_write"
            claims = {f: proposal.field_value(f) for f in spec.claims}
            try:
                execution = executor(conn, evidence=bundle, claims=claims,
                                     decision_id=decision_id, now=now)
            except StaleWrite as exc:
                raise _Rollback("STALE_EVIDENCE", {"error": str(exc)}) from exc
            _checkpoint("after_business_write")
            stage = "decision_insert"
            conn.execute(DECISION_INSERT_SQL, make_decision(engine, bundle, decided_at).params())
            _checkpoint("after_decision_insert")
            stage = "execution_insert"
            conn.execute(
                "INSERT INTO executions (execution_id, decision_id, op, target_id, before_json,"
                " after_json, consumed_table, consumed_id, executed_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (str(uuid.uuid4()), decision_id, execution.op, execution.target_id,
                 dumps(execution.before), dumps(execution.after), execution.consumed_table,
                 execution.consumed_id, decided_at))
            _checkpoint("after_execution_insert")
            _checkpoint("before_commit")
            stage = "commit"
            conn.execute("COMMIT")
            return CommitOutcome(True, ALLOWED, {}, engine, bundle, execution, decided_at)
        except _Rollback as rb:
            return _rolled_back(conn, rb.reason, rb.detail, engine, bundle)
        except sqlite3.Error as exc:
            return _rolled_back(conn, _classify(stage, exc), {"stage": stage, "error": str(exc)},
                                engine, bundle)
        except Exception as exc:  # any other bug: roll back, block
            return _rolled_back(conn, "CONTROLLER_ERROR",
                                {"stage": stage, "error": type(exc).__name__}, engine, bundle)
    finally:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        finally:
            conn.close()


class SqliteExecutionAdapter:
    """The `ports.ExecutionAdapter` over a SQLite file: `commit_allow` on the controller
    connection. The business write, the consumption of single-use evidence and the decision and
    execution rows commit in one SQLite transaction, which is what lets the system call an ALLOW
    atomic. An adapter that cannot do that must not claim it (see ports.ExecutionAdapter)."""

    def __init__(self, db_path: str | Path, *, busy_timeout_s: float) -> None:
        self.db_path = Path(db_path)
        self.busy_timeout_s = busy_timeout_s

    def commit_allow(self, *, contract: Contract, proposal: Proposal, actor_id: str,
                     task_id: str | None, decision_id: str, verified: AsecResult, clock: Clock,
                     make_decision: DecisionFactory) -> CommitOutcome:
        return commit_allow(
            db_path=self.db_path, contract=contract, proposal=proposal, actor_id=actor_id,
            task_id=task_id, decision_id=decision_id, verified=verified, clock=clock,
            make_decision=make_decision, busy_timeout_s=self.busy_timeout_s)


def _classify(stage: str, exc: sqlite3.Error) -> str:
    if _is_busy(exc):
        return "DB_BUSY"
    if stage in ("consume", "business_write"):
        return "EXECUTION_REJECTED"
    if stage in ("decision_insert", "execution_insert"):
        return "AUDIT_WRITE_FAILED"
    if stage == "commit":
        return "COMMIT_FAILED"
    return "DB_ERROR"


def _rolled_back(conn: sqlite3.Connection, reason: str, detail: dict[str, object],
                 engine: EngineResult | None, bundle: EvidenceBundle | None) -> CommitOutcome:
    try:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
    except sqlite3.Error:
        pass  # closing the connection discards the transaction
    return CommitOutcome(False, reason, detail, engine, bundle)
