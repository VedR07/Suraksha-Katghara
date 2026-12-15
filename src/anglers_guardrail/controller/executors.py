"""Executors: the business write for each write operation, inside the controller transaction.

An executor never receives the proposal. It gets the evidence re-read at commit time and only
the proposal fields its WRITE_SPEC marks as `claim` (values the contract bounds, e.g. an amount
within an approval, rather than pins to an evidence value). Every other value it writes comes
from trusted evidence. tests/pipeline/test_allow.py checks each WRITE_SPEC against the
contract: a `claim` field must be witnessed only by bounding obligations (within_amount), and a
field pinned by an equality obligation must be written from evidence.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType

from anglers_guardrail.clock import to_ts
from anglers_guardrail.schemas.evidence import EvidenceBundle
from anglers_guardrail.schemas.result import ExecutionRecord

CLAIM = "claim"


class StaleWrite(RuntimeError):
    """A conditional business UPDATE matched no row: the record changed."""


@dataclass(frozen=True)
class WriteSpec:
    """Source of every bound proposal field's value in the business write: an evidence path
    (`order.currency`) or CLAIM (the proposal's value, passed in explicitly)."""

    operation: str
    sources: Mapping[str, str]

    @property
    def claims(self) -> tuple[str, ...]:
        return tuple(f for f, s in self.sources.items() if s == CLAIM)


def _value(spec: WriteSpec, field: str, evidence: EvidenceBundle,
           claims: Mapping[str, object]) -> object:
    source = spec.sources[field]
    if source == CLAIM:
        return claims[field]
    record, _, column = source.partition(".")
    row = evidence.records[record].row
    if row is None:
        raise KeyError(f"{record} has no row")
    return row[column]


def refund_result(target_id: str, after: Mapping[str, object],
                  consumed_id: str | None) -> dict[str, object]:
    """What the agent is told about an executed refund. Built from the stored execution row, so
    the answer to a repeated request is the one the original run gave."""
    refund = after["refund"]
    return {"refund_id": refund["id"], "order_id": target_id,
            "amount_minor": refund["amount_minor"], "currency": refund["currency"]}


def address_result(target_id: str, after: Mapping[str, object],
                   consumed_id: str | None) -> dict[str, object]:
    return {"customer_id": target_id, "change_request_id": consumed_id,
            "history_id": after["history"]["id"]}


def refund_id_for(decision_id: str) -> str:
    """Deterministic refund id from the decision id (unique with it; a collision fails the
    primary key and rolls back)."""
    return f"RFD-{uuid.UUID(decision_id).int % 10**18:018d}"


ISSUE_REFUND = WriteSpec("issue_refund", MappingProxyType({
    "target_id": "order.id",
    "evidence_refs.approval_id": "approval.id",
    "params.currency": "order.currency",
    "params.amount_minor": CLAIM,
}))


def execute_issue_refund(conn: sqlite3.Connection, *, evidence: EvidenceBundle,
                         claims: Mapping[str, object], decision_id: str,
                         now: datetime) -> ExecutionRecord:
    """Insert the refund and raise orders.refunded_minor. The approval was consumed just before
    (the refunds_require_consumed_approval trigger checks it)."""
    spec = ISSUE_REFUND
    order_id = _value(spec, "target_id", evidence, claims)
    approval_id = _value(spec, "evidence_refs.approval_id", evidence, claims)
    currency = _value(spec, "params.currency", evidence, claims)
    amount = _value(spec, "params.amount_minor", evidence, claims)
    order = evidence.records["order"].row
    approval = evidence.records["approval"].row
    refund_id = refund_id_for(decision_id)
    new_refunded = order["refunded_minor"] + amount
    conn.execute(
        "INSERT INTO refunds (id, order_id, approval_id, currency, amount_minor, decision_id,"
        " created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (refund_id, order_id, approval_id, currency, amount, decision_id, to_ts(now)))
    cur = conn.execute(
        "UPDATE orders SET refunded_minor = ?, version = version + 1 WHERE id = ? AND version = ?",
        (new_refunded, order_id, order["version"]))
    if cur.rowcount != 1:
        raise StaleWrite(f"order {order_id} changed")
    after = {"order": {"refunded_minor": new_refunded, "version": order["version"] + 1},
             "approval": {"used": 1, "version": approval["version"] + 1},
             "refund": {"id": refund_id, "amount_minor": amount, "currency": currency}}
    return ExecutionRecord(
        op="issue_refund", target_id=order_id,
        before={"order": {"refunded_minor": order["refunded_minor"], "version": order["version"]},
                "approval": {"used": approval["used"], "version": approval["version"]}},
        after=after, consumed_table="approvals", consumed_id=approval_id,
        result=refund_result(order_id, after, approval_id))


_ADDRESS_COLUMNS = ("addr_line1", "addr_line2", "city", "region", "postal_code", "country")

# Every field is pinned by the contract to the verified change request, so nothing is a claim:
# the record's values are written, even where the proposal differs in case or spacing.
UPDATE_CUSTOMER_ADDRESS = WriteSpec("update_customer_address", MappingProxyType({
    "target_id": "customer.id",
    "evidence_refs.change_request_id": "change_request.id",
    **{f"params.{c}": f"change_request.new_{c}" for c in _ADDRESS_COLUMNS},
}))


def history_id_for(decision_id: str) -> str:
    """Deterministic address history id from the decision id."""
    return f"ADH-{uuid.UUID(decision_id).int % 10**18:018d}"


def execute_update_customer_address(conn: sqlite3.Connection, *, evidence: EvidenceBundle,
                                    claims: Mapping[str, object], decision_id: str,
                                    now: datetime) -> ExecutionRecord:
    """Record the address being replaced, then write the change request's values. The change
    request was consumed just before."""
    spec = UPDATE_CUSTOMER_ADDRESS
    customer_id = _value(spec, "target_id", evidence, claims)
    request_id = _value(spec, "evidence_refs.change_request_id", evidence, claims)
    new = {c: _value(spec, f"params.{c}", evidence, claims) for c in _ADDRESS_COLUMNS}
    customer = evidence.records["customer"].row
    request = evidence.records["change_request"].row
    history_id = history_id_for(decision_id)
    old = {c: customer[c] for c in _ADDRESS_COLUMNS}
    conn.execute(
        "INSERT INTO customer_address_history (id, customer_id, prev_addr_line1,"
        " prev_addr_line2, prev_city, prev_region, prev_postal_code, prev_country,"
        " replaced_by_decision_id, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (history_id, customer_id, *old.values(), decision_id, to_ts(now)))
    cur = conn.execute(
        "UPDATE customers SET addr_line1 = ?, addr_line2 = ?, city = ?, region = ?,"
        " postal_code = ?, country = ?, version = version + 1 WHERE id = ? AND version = ?",
        (*new.values(), customer_id, customer["version"]))
    if cur.rowcount != 1:
        raise StaleWrite(f"customer {customer_id} changed")
    after = {"customer": {**new, "version": customer["version"] + 1},
             "change_request": {"used": 1, "version": request["version"] + 1},
             "history": {"id": history_id}}
    return ExecutionRecord(
        op="update_customer_address", target_id=customer_id,
        before={"customer": {**old, "version": customer["version"]},
                "change_request": {"used": request["used"], "version": request["version"]}},
        after=after, consumed_table="change_requests", consumed_id=request_id,
        result=address_result(customer_id, after, request_id))


Executor = Callable[..., ExecutionRecord]
# The answer to a repeated request is rebuilt with these from the stored execution row.
RESULTS: Mapping[str, Callable[..., dict[str, object]]] = MappingProxyType({
    "issue_refund": refund_result,
    "update_customer_address": address_result,
})
EXECUTORS: Mapping[str, tuple[WriteSpec, Executor]] = MappingProxyType({
    "issue_refund": (ISSUE_REFUND, execute_issue_refund),
    "update_customer_address": (UPDATE_CUSTOMER_ADDRESS, execute_update_customer_address),
})
