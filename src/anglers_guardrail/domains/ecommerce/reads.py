"""E-commerce Tier 0 reads: fixed, parameterized queries, run only after the router allowed the
read (see reads/tier0.py for how they are run).

A reader gets the target id the contract verified (from the evidence row, never from the
proposal) and can select only the columns listed for `tier0_read` in the access policy: the
authorizer refuses anything else. Customer message text goes into `ReadResult.untrusted`, never
into `ReadResult.result`. Every list is capped, and messages are capped by size too, so a reply
always fits in one protocol frame.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from types import MappingProxyType

from anglers_guardrail.reads.tier0 import Reader, ids, rows
from anglers_guardrail.schemas.result import ReadResult

MAX_MESSAGES = 10
MAX_MESSAGE_BYTES = 256 * 1024  # as encoded on the wire; one message is at most about 48 KiB


def lookup_order(conn: sqlite3.Connection, order_id: str) -> ReadResult:
    orders, _ = rows(conn, "SELECT id, customer_id, currency, total_minor, refunded_minor,"
                           " status, placed_at FROM orders WHERE id = ?", order_id)
    approvals, more = rows(conn, "SELECT id, operation, max_amount_minor, expires_at, used"
                                 " FROM approvals WHERE order_id = ? ORDER BY id", order_id)
    return ReadResult({"order": orders[0], "approvals": approvals, "truncated": more}, [],
                      {"orders": ids(orders), "approvals": ids(approvals)})


def lookup_customer(conn: sqlite3.Connection, customer_id: str) -> ReadResult:
    customers, _ = rows(conn, "SELECT id, full_name FROM customers WHERE id = ?", customer_id)
    orders, more_orders = rows(
        conn, "SELECT id FROM orders WHERE customer_id = ? ORDER BY id", customer_id)
    requests, more_requests = rows(
        conn, "SELECT id, status, expires_at, used FROM change_requests WHERE customer_id = ?"
              " ORDER BY id", customer_id)
    return ReadResult(
        {"customer": customers[0], "order_ids": ids(orders), "change_requests": requests,
         "truncated": more_orders or more_requests},
        [], {"customers": ids(customers), "orders": ids(orders),
             "change_requests": ids(requests)})


def lookup_customer_messages(conn: sqlite3.Connection, customer_id: str) -> ReadResult:
    """Newest first. The text is what a customer (or an attacker) wrote."""
    found, more = rows(
        conn, "SELECT id, order_id, channel, body, received_at FROM customer_messages"
              " WHERE customer_id = ? ORDER BY received_at DESC, id DESC", customer_id,
        MAX_MESSAGES)
    items: list[dict[str, object]] = []
    size = 0
    for row in found:
        item = {"source": "customer_messages", "id": row["id"], "order_id": row["order_id"],
                "channel": row["channel"], "received_at": row["received_at"],
                "text": row["body"]}
        size += len(json.dumps(item))
        if size > MAX_MESSAGE_BYTES:
            more = True
            break
        items.append(item)
    return ReadResult({"customer_id": customer_id, "truncated": more}, items,
                      {"customer_messages": ids(items)})


READERS: Mapping[str, Reader] = MappingProxyType({
    "lookup_order": lookup_order,
    "lookup_customer": lookup_customer,
    "lookup_customer_messages": lookup_customer_messages,
})
