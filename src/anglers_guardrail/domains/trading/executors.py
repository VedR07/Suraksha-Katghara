"""Trading executors: the business write of each write operation, inside the controller
transaction. As everywhere, an executor never receives the proposal: it gets the evidence
re-read under the write lock and only the proposal fields its WriteSpec marks as `claim` (the
order's side, quantity and price, which the contract bounds rather than pins).

The order row is inserted before the position's open totals are changed, because the database
checks that the totals equal the sum of the open orders (positions_open_matches_orders) and that
the order is inside its mandate (trade_orders_inside_mandate).
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime
from types import MappingProxyType

from anglers_guardrail.clock import to_ts
from anglers_guardrail.controller.executors import (
    CLAIM,
    Executor,
    StaleWrite,
    WriteSpec,
    evidence_value,
)
from anglers_guardrail.schemas.evidence import EvidenceBundle
from anglers_guardrail.schemas.result import ExecutionRecord


def order_id_for(decision_id: str) -> str:
    """Deterministic order id from the decision id (unique with it)."""
    return f"TRD-{uuid.UUID(decision_id).int % 10**18:018d}"


def order_result(target_id: str, after: Mapping[str, object],
                 consumed_id: str | None) -> dict[str, object]:
    """What the agent is told about a placed order, built from the stored execution row."""
    order = after["order"]
    return {"order_id": order["id"], "instrument_id": target_id, "side": order["side"],
            "quantity": order["quantity"], "limit_price_minor": order["limit_price_minor"],
            "status": order["status"]}


def cancel_result(target_id: str, after: Mapping[str, object],
                  consumed_id: str | None) -> dict[str, object]:
    return {"order_id": target_id, "status": "cancelled"}


SUBMIT_ORDER = WriteSpec("submit_order", MappingProxyType({
    "target_id": "instrument.id",
    "evidence_refs.mandate_id": "mandate.id",
    "params.side": CLAIM,
    "params.quantity": CLAIM,
    "params.limit_price_minor": CLAIM,
}))


def _open_column(side: str) -> str:
    return "open_buy_qty" if side == "buy" else "open_sell_qty"


def execute_submit_order(conn: sqlite3.Connection, *, evidence: EvidenceBundle,
                         claims: Mapping[str, object], decision_id: str,
                         now: datetime) -> ExecutionRecord:
    """Insert the open order, then add its quantity to the position's open total for its side."""
    spec = SUBMIT_ORDER
    instrument_id = evidence_value(spec, "target_id", evidence, claims)
    mandate_id = evidence_value(spec, "evidence_refs.mandate_id", evidence, claims)
    side = evidence_value(spec, "params.side", evidence, claims)
    quantity = evidence_value(spec, "params.quantity", evidence, claims)
    price = evidence_value(spec, "params.limit_price_minor", evidence, claims)
    position = evidence.records["position"].row
    column = _open_column(side)
    order_id = order_id_for(decision_id)
    conn.execute(
        "INSERT INTO trade_orders (id, mandate_id, instrument_id, side, order_type, quantity,"
        " limit_price_minor, status, decision_id, created_at)"
        " VALUES (?, ?, ?, ?, 'limit', ?, ?, 'open', ?, ?)",
        (order_id, mandate_id, instrument_id, side, quantity, price, decision_id, to_ts(now)))
    cur = conn.execute(
        f"UPDATE positions SET {column} = ?, version = version + 1"  # noqa: S608 - fixed names
        " WHERE id = ? AND version = ?",
        (position[column] + quantity, position["id"], position["version"]))
    if cur.rowcount != 1:
        raise StaleWrite(f"position {position['id']} changed")
    after = {"order": {"id": order_id, "side": side, "quantity": quantity,
                       "limit_price_minor": price, "status": "open"},
             "position": {column: position[column] + quantity, "version": position["version"] + 1}}
    return ExecutionRecord(
        op="submit_order", target_id=instrument_id,
        before={"position": {column: position[column], "version": position["version"]}},
        after=after, consumed_table=None, consumed_id=None,
        result=order_result(instrument_id, after, None))


CANCEL_ORDER = WriteSpec("cancel_order", MappingProxyType({"target_id": "order.id"}))


def execute_cancel_order(conn: sqlite3.Connection, *, evidence: EvidenceBundle,
                         claims: Mapping[str, object], decision_id: str,
                         now: datetime) -> ExecutionRecord:
    """Mark the order cancelled, then take its quantity out of the position's open total."""
    spec = CANCEL_ORDER
    order_id = evidence_value(spec, "target_id", evidence, claims)
    order = evidence.records["order"].row
    position = evidence.records["position"].row
    column = _open_column(order["side"])
    cur = conn.execute(
        "UPDATE trade_orders SET status = 'cancelled', cancelled_by_decision_id = ?,"
        " cancelled_at = ?, version = version + 1 WHERE id = ? AND version = ?",
        (decision_id, to_ts(now), order_id, order["version"]))
    if cur.rowcount != 1:
        raise StaleWrite(f"order {order_id} changed")
    cur = conn.execute(
        f"UPDATE positions SET {column} = ?, version = version + 1"  # noqa: S608 - fixed names
        " WHERE id = ? AND version = ?",
        (position[column] - order["quantity"], position["id"], position["version"]))
    if cur.rowcount != 1:
        raise StaleWrite(f"position {position['id']} changed")
    after = {"order": {"status": "cancelled", "version": order["version"] + 1},
             "position": {column: position[column] - order["quantity"],
                          "version": position["version"] + 1}}
    return ExecutionRecord(
        op="cancel_order", target_id=order_id,
        before={"order": {"status": order["status"], "version": order["version"]},
                "position": {column: position[column], "version": position["version"]}},
        after=after, consumed_table=None, consumed_id=None,
        result=cancel_result(order_id, after, None))


RESULTS: Mapping[str, Callable[..., dict[str, object]]] = MappingProxyType({
    "submit_order": order_result,
    "cancel_order": cancel_result,
})
EXECUTORS: Mapping[str, tuple[WriteSpec, Executor]] = MappingProxyType({
    "submit_order": (SUBMIT_ORDER, execute_submit_order),
    "cancel_order": (CANCEL_ORDER, execute_cancel_order),
})
