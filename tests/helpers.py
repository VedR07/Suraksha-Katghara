"""Shared test helpers. They write rows with SQL directly; there is no pipeline code yet."""

from __future__ import annotations

import itertools
import sqlite3
import uuid

import pytest

TS = "2026-06-01T12:00:00Z"
_ids = itertools.count(1)


def new_uuid() -> str:
    return str(uuid.uuid4())


def next_num() -> int:
    return next(_ids)


def denied(conn: sqlite3.Connection, sql: str, params: tuple = ()) -> None:
    """Assert the authorizer refuses `sql` at prepare time."""
    with pytest.raises(sqlite3.DatabaseError, match="not authorized|prohibited"):
        conn.execute(sql, params)


def aborts(conn: sqlite3.Connection, sql: str, params: tuple = (),
           match: str | None = None) -> None:
    """Assert a constraint or trigger rejects `sql`."""
    with pytest.raises(sqlite3.IntegrityError, match=match):
        conn.execute(sql, params)


def insert_run(conn: sqlite3.Connection, decision_id: str, *, op: str = "issue_refund",
               request_id: str | None = None, actor_id: str = "ACT-1001",
               task_id: str | None = None, digest: str | None = None) -> None:
    conn.execute(
        "INSERT INTO pipeline_runs (decision_id, started_at, actor_id, task_id, op, client,"
        " proposal_raw, request_id, request_digest) VALUES (?, ?, ?, ?, ?, 'test', '{}', ?, ?)",
        (decision_id, TS, actor_id, task_id, op, request_id,
         digest if digest is not None or request_id is None else "d" * 64),
    )


def insert_request_event(conn: sqlite3.Connection, *, kind: str = "STATUS_QUERY",
                         result: str = "UNKNOWN", request_id: str = "a" * 32,
                         actor_id: str = "ACT-1001", task_id: str = "t1",
                         original: str | None = None) -> str:
    event_id = new_uuid()
    conn.execute(
        "INSERT INTO request_events (event_id, recorded_at, request_id, actor_id, task_id,"
        " original_decision_id, kind, result) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (event_id, TS, request_id, actor_id, task_id, original, kind, result))
    return event_id


def insert_decision(
    conn: sqlite3.Connection,
    decision_id: str,
    *,
    routed: str = "ALLOW",
    final: str | None = None,
    effect: str = "write",
    tier: int | None = 1,
    contract_hash: str | None = "c" * 64,
    policy_hash: str | None = "p" * 64,
) -> None:
    conn.execute(
        "INSERT INTO decisions (decision_id, decided_at, effect, routed_verdict, final_verdict, "
        "reason_code, reasons_json, tier, contract_hash, policy_hash, obligations_json, "
        "evidence_json, evidence_refs_json, missing_refs_json, latency_json) "
        "VALUES (?, ?, ?, ?, ?, 'TEST', '[]', ?, ?, ?, '[]', '{}', '{}', '[]', '{}')",
        (decision_id, TS, effect, routed, final or routed, tier, contract_hash, policy_hash),
    )


def consume(conn: sqlite3.Connection, table: str, record_id: str, decision_id: str) -> None:
    cur = conn.execute(
        f"UPDATE {table} SET used = 1, used_at = ?, used_by_decision_id = ?, "  # noqa: S608
        "version = version + 1 WHERE id = ? AND used = 0",
        (TS, decision_id, record_id),
    )
    assert cur.rowcount == 1


def insert_execution(conn: sqlite3.Connection, decision_id: str, *, op: str, target: str,
                     consumed: tuple[str, str] | None = None) -> None:
    table, cid = consumed if consumed else (None, None)
    conn.execute(
        "INSERT INTO executions (execution_id, decision_id, op, target_id, before_json, "
        "after_json, consumed_table, consumed_id, executed_at) "
        "VALUES (?, ?, ?, ?, '{}', '{}', ?, ?, ?)",
        (new_uuid(), decision_id, op, target, table, cid, TS),
    )


def allow_refund(run_conn: sqlite3.Connection, ctl: sqlite3.Connection, *, approval_id: str,
                 order_id: str, amount: int, currency: str = "INR") -> tuple[str, str]:
    """Run the R7 ALLOW transaction for a refund by hand. Returns (decision_id, refund_id)."""
    decision_id, refund_id = new_uuid(), f"RFD-{next_num()}"
    insert_run(run_conn, decision_id)
    ctl.execute("BEGIN IMMEDIATE")
    try:
        consume(ctl, "approvals", approval_id, decision_id)
        ctl.execute(
            "INSERT INTO refunds (id, order_id, approval_id, currency, amount_minor, decision_id, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (refund_id, order_id, approval_id, currency, amount, decision_id, TS),
        )
        ctl.execute(
            "UPDATE orders SET refunded_minor = refunded_minor + ?, version = version + 1 "
            "WHERE id = ?",
            (amount, order_id),
        )
        insert_decision(ctl, decision_id)
        insert_execution(ctl, decision_id, op="issue_refund", target=order_id,
                         consumed=("approvals", approval_id))
        ctl.execute("COMMIT")
    except BaseException:
        ctl.execute("ROLLBACK")
        raise
    return decision_id, refund_id


def reverse_refund(run_conn: sqlite3.Connection, ctl: sqlite3.Connection, *, refund_id: str,
                   order_id: str, amount: int) -> str:
    """Run a reversal transaction by hand. Returns the decision_id."""
    decision_id = new_uuid()
    insert_run(run_conn, decision_id, op="reverse_refund")
    ctl.execute("BEGIN IMMEDIATE")
    try:
        insert_decision(ctl, decision_id)
        ctl.execute(
            "INSERT INTO refund_reversals (id, refund_id, decision_id, created_at) "
            "VALUES (?, ?, ?, ?)",
            (f"RRV-{next_num()}", refund_id, decision_id, TS),
        )
        ctl.execute(
            "UPDATE orders SET refunded_minor = refunded_minor - ?, version = version + 1 "
            "WHERE id = ?",
            (amount, order_id),
        )
        insert_execution(ctl, decision_id, op="reverse_refund", target=order_id)
        ctl.execute("COMMIT")
    except BaseException:
        ctl.execute("ROLLBACK")
        raise
    return decision_id


ADDRESS_COLS = ["addr_line1", "addr_line2", "city", "region", "postal_code", "country"]


def insert_address_history(conn: sqlite3.Connection, customer_id: str, decision_id: str) -> str:
    """Record the customer's current address as replaced by `decision_id`. Returns the id."""
    hid = f"ADH-{next_num()}"
    conn.execute(
        "INSERT INTO customer_address_history (id, customer_id, prev_addr_line1, prev_addr_line2, "
        "prev_city, prev_region, prev_postal_code, prev_country, replaced_by_decision_id, "
        "recorded_at) SELECT ?, id, addr_line1, addr_line2, city, region, postal_code, country, "
        "?, ? FROM customers WHERE id = ?",
        (hid, decision_id, TS, customer_id),
    )
    return hid


def allow_address_update(run_conn: sqlite3.Connection, ctl: sqlite3.Connection, *,
                         customer_id: str, change_request_id: str) -> str:
    """Run the ALLOW transaction for an address change by hand. Returns the decision_id."""
    decision_id = new_uuid()
    insert_run(run_conn, decision_id, op="update_customer_address")
    ctl.execute("BEGIN IMMEDIATE")
    try:
        consume(ctl, "change_requests", change_request_id, decision_id)
        insert_address_history(ctl, customer_id, decision_id)
        ctl.execute(
            "UPDATE customers SET addr_line1 = cr.new_addr_line1, addr_line2 = cr.new_addr_line2, "
            "city = cr.new_city, region = cr.new_region, postal_code = cr.new_postal_code, "
            "country = cr.new_country, version = customers.version + 1 "
            "FROM change_requests AS cr WHERE cr.id = ? AND customers.id = ?",
            (change_request_id, customer_id),
        )
        insert_decision(ctl, decision_id)
        insert_execution(ctl, decision_id, op="update_customer_address", target=customer_id,
                         consumed=("change_requests", change_request_id))
        ctl.execute("COMMIT")
    except BaseException:
        ctl.execute("ROLLBACK")
        raise
    return decision_id
