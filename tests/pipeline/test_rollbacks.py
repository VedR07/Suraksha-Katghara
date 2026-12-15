"""Rollback paths of the ALLOW transaction: evidence that changes between verify and commit,
time-based expiry at commit, faults at every step, and a locked database."""

from __future__ import annotations

import sqlite3
import threading
from datetime import timedelta

import pytest
from pipeline_support import add_approval, at_stage, decision, refund, state

from anglers_guardrail.audit.integrity import incomplete_runs
from anglers_guardrail.clock import to_ts
from anglers_guardrail.controller import controller
from anglers_guardrail.db.connections import integrity_read_conn
from anglers_guardrail.db.migrate import migration_conn
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from conftest import NOW
from helpers import (
    allow_refund,
    consume,
    insert_decision,
    insert_execution,
    insert_run,
    new_uuid,
)
from scope_support import ensure_scope

STAGES_AFTER_BEGIN = ["after_begin", "after_reread", "after_rerun", "after_consume",
                      "after_business_write", "after_decision_insert", "after_execution_insert",
                      "before_commit"]


def assert_rolled_back(raw, r, reason: str) -> dict:
    assert (r.routed_verdict, r.final_verdict, r.reason_code) == (
        Verdict.ALLOW, Verdict.BLOCK, reason)
    assert r.execution is None and r.agent_view().result is None
    assert r.agent_view().failed_check is None
    d = decision(raw, r.decision_id)
    assert (d["routed_verdict"], d["final_verdict"], d["reason_code"]) == ("ALLOW", "BLOCK",
                                                                           reason)
    assert d["reasons_json"]["rollback"]["reason_code"] == reason
    assert raw.execute("SELECT count(*) FROM executions WHERE decision_id = ?",
                       (r.decision_id,)).fetchone()[0] == 0
    return d


# ─────────────────────────────── Evidence changed between verify and commit ───────────────


def test_approval_consumed_between_verify_and_commit(pipeline, raw, monkeypatch) -> None:
    at_stage(monkeypatch, "before_begin", lambda: allow_refund(
        raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=100_000))
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    assert_rolled_back(raw, r, "APPROVAL_CONSUMED")
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1  # the other one only


def test_order_changed_but_still_valid_is_stale(pipeline, raw, monkeypatch) -> None:
    """Another refund leaves enough balance, so the re-run alone would PASS: only the read_set
    version check catches it."""
    at_stage(monkeypatch, "before_begin", lambda: allow_refund(
        raw, raw, approval_id=F.APPROVAL_A_BY_LEAD, order_id=F.ORDER_A, amount=100_000))
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    d = assert_rolled_back(raw, r, "STALE_EVIDENCE")
    assert r.commit_engine.outcome == "PASS"  # the re-run passed; the version check blocked
    assert ["orders", F.ORDER_A, 1] in d["reasons_json"]["rollback"]["changed"]
    assert raw.execute("SELECT used FROM approvals WHERE id = ?", (F.APPROVAL_A,)).fetchone() \
        == (0,)


def test_permission_revoked_between_verify_and_commit(pipeline, raw, monkeypatch) -> None:
    at_stage(monkeypatch, "before_begin", lambda: raw.execute(
        "UPDATE actor_permissions SET revoked_at = ?, version = version + 1 "
        "WHERE actor_id = ? AND permission = 'refund.issue'", (to_ts(NOW), F.AGENT)))
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    assert_rolled_back(raw, r, "STALE_EVIDENCE")


# ─────────────────────────────── Time-of-check vs time-of-commit ──────────────────────────


def test_approval_expires_between_verify_and_commit(pipeline, raw, clock, monkeypatch) -> None:
    approval = add_approval(raw, expires_in=timedelta(seconds=1))
    at_stage(monkeypatch, "before_begin", lambda: clock.advance(2))
    before = state(raw)
    r = pipeline.submit(refund(approval=approval), actor_id=F.AGENT, task_id="t")
    d = assert_rolled_back(raw, r, "EXPIRED_AT_COMMIT")
    assert d["reasons_json"]["rollback"]["obligation"] == "approval_current"
    assert r.asec.outcome == "PASS"  # it was valid when verified
    assert state(raw) == before


def test_scheduled_revocation_passes_between_verify_and_commit(pipeline, raw, clock,
                                                              monkeypatch) -> None:
    raw.execute("UPDATE actor_permissions SET revoked_at = ?, version = version + 1 "
                "WHERE actor_id = ? AND permission = 'refund.issue'",
                (to_ts(NOW + timedelta(seconds=1)), F.AGENT))
    at_stage(monkeypatch, "before_begin", lambda: clock.advance(2))
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    d = assert_rolled_back(raw, r, "EXPIRED_AT_COMMIT")
    assert d["reasons_json"]["rollback"]["obligation"] == "actor_authorized"


def test_no_time_change_commits(pipeline, raw, clock, monkeypatch) -> None:
    approval = add_approval(raw, expires_in=timedelta(seconds=3))
    at_stage(monkeypatch, "before_begin", lambda: clock.advance(2))
    r = pipeline.submit(refund(approval=approval), actor_id=F.AGENT, task_id="t")
    assert r.final_verdict is Verdict.ALLOW


def test_reread_happens_under_the_write_lock(pipeline, db, monkeypatch) -> None:
    outcome: list[str] = []

    def try_to_write() -> None:
        other = migration_conn(db, busy_timeout_s=0)
        try:
            other.execute("BEGIN IMMEDIATE")
            outcome.append("got the lock")
            other.execute("ROLLBACK")
        except sqlite3.OperationalError as exc:
            outcome.append(str(exc))
        finally:
            other.close()

    at_stage(monkeypatch, "after_reread", try_to_write)
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    assert outcome == ["database is locked"]
    assert r.final_verdict is Verdict.ALLOW


# ─────────────────────────────── Faults at every step ─────────────────────────────────────


@pytest.mark.parametrize("stage", STAGES_AFTER_BEGIN)
def test_fault_at_each_step_rolls_everything_back(pipeline, raw, monkeypatch, stage) -> None:
    def boom() -> None:
        raise RuntimeError(f"injected at {stage}")

    seen = at_stage(monkeypatch, stage, boom)
    before = state(raw)
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    assert seen == [stage]
    d = assert_rolled_back(raw, r, "CONTROLLER_ERROR")
    assert d["reasons_json"]["rollback"]["error"] == "RuntimeError"
    assert state(raw) == before


def test_database_rejection_at_the_business_write(pipeline, raw, monkeypatch) -> None:
    """A DB backstop firing inside the transaction (here: the refund insert hits a refund row
    with the same id) rolls back with EXECUTION_REJECTED."""
    monkeypatch.setattr("anglers_guardrail.domains.ecommerce.executors.refund_id_for",
                        lambda _d: "RFD-1")
    raw.execute("INSERT INTO approvals (id, operation, order_id, currency, max_amount_minor, "
                "approved_by, issued_at, expires_at, used, used_at, used_by_decision_id) "
                "SELECT 'APR-6999', 'issue_refund', 'ORD-1002', 'INR', 1, 'ACT-1003', "
                "'2026-05-01T00:00:00Z', '2026-07-01T00:00:00Z', 0, NULL, NULL")
    other = new_uuid()
    insert_run(raw, other)
    raw.execute("BEGIN")
    consume(raw, "approvals", "APR-6999", other)
    raw.execute("INSERT INTO refunds (id, order_id, approval_id, currency, amount_minor, "
                "decision_id, created_at) VALUES ('RFD-1', 'ORD-1002', 'APR-6999', 'INR', 1, ?,"
                " '2026-06-01T12:00:00Z')", (other,))
    raw.execute("UPDATE orders SET refunded_minor = 1, version = version + 1 WHERE id = 'ORD-1002'")
    insert_decision(raw, other)
    insert_execution(raw, other, op="issue_refund", target="ORD-1002",
                     consumed=("approvals", "APR-6999"))
    raw.execute("COMMIT")
    before = state(raw)
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    assert_rolled_back(raw, r, "EXECUTION_REJECTED")
    assert state(raw) == before


# ─────────────────────────────── DB_BUSY ──────────────────────────────────────────────────


class LockHolder(threading.Thread):
    """Holds the database write lock for `seconds` from its own connection."""

    def __init__(self, db, seconds: float) -> None:
        super().__init__(daemon=True)
        self.db, self.seconds = db, seconds
        self.locked = threading.Event()

    def run(self) -> None:
        conn = migration_conn(self.db)
        try:
            conn.execute("BEGIN IMMEDIATE")
            self.locked.set()
            threading.Event().wait(self.seconds)
            conn.execute("ROLLBACK")
        finally:
            conn.close()


def hold_lock_at_begin(monkeypatch, db, seconds: float) -> LockHolder:
    holder = LockHolder(db, seconds)

    def start() -> None:
        holder.start()
        assert holder.locked.wait(5)

    at_stage(monkeypatch, "before_begin", start)
    return holder


def test_db_busy_then_recorded_once_the_lock_is_released(db, clock, raw, monkeypatch) -> None:
    pipeline = Pipeline(db, clock=clock, busy_timeout_s=0.1, audit_attempts=8,
                        audit_backoff_s=0.1)
    holder = hold_lock_at_begin(monkeypatch, db, 0.5)
    before = state(raw)
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    holder.join(5)
    assert r.audit_status == "WRITTEN"
    assert_rolled_back(raw, r, "DB_BUSY")
    assert state(raw) == before


def test_db_busy_throughout_leaves_an_incomplete_run(db, clock, raw, monkeypatch) -> None:
    pipeline = Pipeline(db, clock=clock, busy_timeout_s=0.05, audit_attempts=2,
                        audit_backoff_s=0.01)
    holder = hold_lock_at_begin(monkeypatch, db, 1.5)
    before = state(raw)
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    holder.join(5)
    assert (r.final_verdict, r.reason_code, r.audit_status) == (Verdict.BLOCK, "DB_BUSY",
                                                                "MISSING")
    assert decision(raw, r.decision_id) is None
    assert state(raw) == before
    conn = integrity_read_conn(db)
    try:
        assert incomplete_runs(conn, now=NOW, min_age=timedelta(seconds=60)) == []
        assert incomplete_runs(conn, now=NOW + timedelta(seconds=60),
                               min_age=timedelta(seconds=60)) == [r.decision_id]
    finally:
        conn.close()


def test_busy_before_the_run_row_runs_nothing(db, clock, raw) -> None:
    pipeline = Pipeline(db, clock=clock, busy_timeout_s=0.05)
    ensure_scope(db, "t")  # declared before the lock: setting it up must not wait for the lock
    holder = LockHolder(db, 1.0)
    holder.start()
    assert holder.locked.wait(5)
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    holder.join(5)
    assert (r.final_verdict, r.reason_code, r.audit_status) == (Verdict.BLOCK,
                                                                "AUDIT_UNAVAILABLE", "MISSING")
    assert raw.execute("SELECT count(*) FROM pipeline_runs").fetchone()[0] == 0
    assert r.asec is None


# ─────────────────────────────── Consumption is conditional ───────────────────────────────


def test_consume_refuses_a_used_or_changed_record(db, raw) -> None:
    """Defence in depth under the write lock: the consume UPDATE must match exactly the row
    version verification saw, still unused."""
    from anglers_guardrail.db.connections import controller_conn
    from anglers_guardrail.schemas.evidence import EvidenceRecord, EvidenceStatus

    allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=1)
    stale = EvidenceRecord("approval", "approvals", EvidenceStatus.FOUND, F.APPROVAL_A,
                           {"id": F.APPROVAL_A, "used": 0, "version": 1})
    conn = controller_conn(db)
    try:
        conn.execute("BEGIN IMMEDIATE")
        with pytest.raises(controller._Rollback) as exc:
            controller._consume(conn, "approvals", stale, new_uuid(), to_ts(NOW))
        assert exc.value.reason == "APPROVAL_CONSUMED"
        with pytest.raises(controller._Rollback) as exc:
            controller._consume(conn, "orders", stale, new_uuid(), to_ts(NOW))
        assert exc.value.reason == "EXECUTION_REJECTED"
    finally:
        conn.execute("ROLLBACK")
        conn.close()
