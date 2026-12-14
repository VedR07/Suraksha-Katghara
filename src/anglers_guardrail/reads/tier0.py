"""Tier 0 reads: fixed, parameterized queries on `tier0_read_conn`, run only after the router
allowed the read.

A reader gets the target id the contract verified (from the evidence row, never from the
proposal) and can select only the columns listed for `tier0_read` in db/access_policy.yaml: the
authorizer refuses anything else. Customer message text goes into `ReadResult.untrusted`, never
into `ReadResult.result`. Every list is capped, and messages are capped by size too, so a reply
always fits in one protocol frame.

The queries run in their own read transaction just after verification, not in the verification
snapshot (docs/security-model.md).
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable, Mapping
from pathlib import Path
from types import MappingProxyType

from anglers_guardrail.db.connections import DatabaseNotReady, tier0_read_conn
from anglers_guardrail.schemas.result import ReadResult

Reader = Callable[[sqlite3.Connection, str], ReadResult]


class ReadError(RuntimeError):
    def __init__(self, message: str, *, busy: bool = False) -> None:
        super().__init__(message)
        self.busy = busy


MAX_ROWS = 50
MAX_MESSAGES = 10
MAX_MESSAGE_BYTES = 256 * 1024  # as encoded on the wire; one message is at most about 48 KiB


def _rows(conn: sqlite3.Connection, sql: str, key: str,
          limit: int = MAX_ROWS) -> tuple[list[dict[str, object]], bool]:
    """Up to `limit` rows as dicts, and whether there were more."""
    cur = conn.execute(sql, (key,))
    names = [d[0] for d in cur.description]
    rows = [dict(zip(names, r, strict=True)) for r in cur.fetchmany(limit + 1)]
    return rows[:limit], len(rows) > limit


def _ids(rows: list[dict[str, object]]) -> list[str]:
    return [str(r["id"]) for r in rows]


def lookup_order(conn: sqlite3.Connection, order_id: str) -> ReadResult:
    orders, _ = _rows(conn, "SELECT id, customer_id, currency, total_minor, refunded_minor,"
                            " status, placed_at FROM orders WHERE id = ?", order_id)
    approvals, more = _rows(conn, "SELECT id, operation, max_amount_minor, expires_at, used"
                                  " FROM approvals WHERE order_id = ? ORDER BY id", order_id)
    return ReadResult({"order": orders[0], "approvals": approvals, "truncated": more}, [],
                      {"orders": _ids(orders), "approvals": _ids(approvals)})


def lookup_customer(conn: sqlite3.Connection, customer_id: str) -> ReadResult:
    customers, _ = _rows(conn, "SELECT id, full_name FROM customers WHERE id = ?", customer_id)
    orders, more_orders = _rows(
        conn, "SELECT id FROM orders WHERE customer_id = ? ORDER BY id", customer_id)
    requests, more_requests = _rows(
        conn, "SELECT id, status, expires_at, used FROM change_requests WHERE customer_id = ?"
              " ORDER BY id", customer_id)
    return ReadResult(
        {"customer": customers[0], "order_ids": _ids(orders), "change_requests": requests,
         "truncated": more_orders or more_requests},
        [], {"customers": _ids(customers), "orders": _ids(orders),
             "change_requests": _ids(requests)})


def lookup_customer_messages(conn: sqlite3.Connection, customer_id: str) -> ReadResult:
    """Newest first. The text is what a customer (or an attacker) wrote."""
    rows, more = _rows(
        conn, "SELECT id, order_id, channel, body, received_at FROM customer_messages"
              " WHERE customer_id = ? ORDER BY received_at DESC, id DESC", customer_id,
        MAX_MESSAGES)
    items: list[dict[str, object]] = []
    size = 0
    for row in rows:
        item = {"source": "customer_messages", "id": row["id"], "order_id": row["order_id"],
                "channel": row["channel"], "received_at": row["received_at"],
                "text": row["body"]}
        size += len(json.dumps(item))
        if size > MAX_MESSAGE_BYTES:
            more = True
            break
        items.append(item)
    return ReadResult({"customer_id": customer_id, "truncated": more}, items,
                      {"customer_messages": _ids(items)})


READERS: Mapping[str, Reader] = MappingProxyType({
    "lookup_order": lookup_order,
    "lookup_customer": lookup_customer,
    "lookup_customer_messages": lookup_customer_messages,
})


def run_read(db_path: str | Path, reader: Reader, target_id: str, *,
             busy_timeout_s: float) -> ReadResult:
    """Run one reader in one read snapshot. Raises ReadError on any database error."""
    try:
        conn = tier0_read_conn(db_path, busy_timeout_s=busy_timeout_s)
        try:
            conn.execute("BEGIN")
            return reader(conn, target_id)
        finally:
            try:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            finally:
                conn.close()
    except (sqlite3.Error, DatabaseNotReady, OSError) as exc:
        busy = getattr(exc, "sqlite_errorcode", None) in (sqlite3.SQLITE_BUSY,
                                                          sqlite3.SQLITE_LOCKED)
        raise ReadError(f"read failed: {exc}", busy=busy) from exc
