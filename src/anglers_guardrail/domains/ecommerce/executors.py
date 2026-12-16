"""E-commerce executors: the business write for each write operation, inside the controller
transaction.

An executor never receives the proposal. It gets the evidence re-read at commit time and only
the proposal fields its WRITE_SPEC marks as `claim` (values the contract bounds, e.g. an amount
within an approval, rather than pins to an evidence value). Every other value it writes comes
from trusted evidence. tests/pipeline/test_allow.py checks each WRITE_SPEC against the
contract: a `claim` field must be witnessed only by bounding obligations
(within_amount, within_approved_amount), and a field pinned
by an equality obligation must be written from evidence.
"""

from __future__ import annotations

import sqlite3
import uuid
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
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
    order_id = evidence_value(spec, "target_id", evidence, claims)
    approval_id = evidence_value(spec, "evidence_refs.approval_id", evidence, claims)
    currency = evidence_value(spec, "params.currency", evidence, claims)
    amount = evidence_value(spec, "params.amount_minor", evidence, claims)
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

REVERT_WINDOW = timedelta(days=7)  # how long after a change it may be reverted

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
    customer_id = evidence_value(spec, "target_id", evidence, claims)
    request_id = evidence_value(spec, "evidence_refs.change_request_id", evidence, claims)
    new = {c: evidence_value(spec, f"params.{c}", evidence, claims) for c in _ADDRESS_COLUMNS}
    customer = evidence.records["customer"].row
    request = evidence.records["change_request"].row
    history_id = history_id_for(decision_id)
    old = {c: customer[c] for c in _ADDRESS_COLUMNS}
    conn.execute(
        "INSERT INTO customer_address_history (id, customer_id, prev_addr_line1,"
        " prev_addr_line2, prev_city, prev_region, prev_postal_code, prev_country,"
        " replaced_by_decision_id, recorded_at, kind, revert_expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'change', ?)",
        (history_id, customer_id, *old.values(), decision_id, to_ts(now),
         to_ts(now + REVERT_WINDOW)))
    cur = conn.execute(
        "UPDATE customers SET addr_line1 = ?, addr_line2 = ?, city = ?, region = ?,"
        " postal_code = ?, country = ?, last_history_id = ?, version = version + 1"
        " WHERE id = ? AND version = ?",
        (*new.values(), history_id, customer_id, customer["version"]))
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


# ─────────────────────────────── reverse_refund ───────────────────────────────────────────
# Nothing is a claim: the proposal names the refund and the approval and sends no value.
REVERSE_REFUND = WriteSpec("reverse_refund", MappingProxyType({
    "target_id": "refund.id",
    "evidence_refs.approval_id": "approval.id",
}))


def reversal_id_for(decision_id: str) -> str:
    return f"RRV-{uuid.UUID(decision_id).int % 10**18:018d}"


def reverse_result(target_id: str, after: Mapping[str, object],
                   consumed_id: str | None) -> dict[str, object]:
    return {"refund_id": target_id, "reversal_id": after["reversal"]["id"],
            "order_id": after["reversal"]["order_id"],
            "amount_minor": after["reversal"]["amount_minor"],
            "reversal_approval_id": consumed_id}


def execute_reverse_refund(conn: sqlite3.Connection, *, evidence: EvidenceBundle,
                           claims: Mapping[str, object], decision_id: str,
                           now: datetime) -> ExecutionRecord:
    """Insert the reversal row (a trigger moves the refund's state to 'reversed'), then lower
    orders.refunded_minor by the refund's amount. The approval was consumed just before."""
    spec = REVERSE_REFUND
    refund_id = evidence_value(spec, "target_id", evidence, claims)
    approval_id = evidence_value(spec, "evidence_refs.approval_id", evidence, claims)
    refund = evidence.records["refund"].row
    order = evidence.records["order"].row
    approval = evidence.records["approval"].row
    state = evidence.records["refund_state"].row
    reversal_id = reversal_id_for(decision_id)
    amount = refund["amount_minor"]
    conn.execute("INSERT INTO refund_reversals (id, refund_id, decision_id, created_at)"
                 " VALUES (?, ?, ?, ?)", (reversal_id, refund_id, decision_id, to_ts(now)))
    cur = conn.execute(
        "UPDATE orders SET refunded_minor = ?, version = version + 1 WHERE id = ? AND version = ?",
        (order["refunded_minor"] - amount, order["id"], order["version"]))
    if cur.rowcount != 1:
        raise StaleWrite(f"order {order['id']} changed")
    after = {"order": {"refunded_minor": order["refunded_minor"] - amount,
                       "version": order["version"] + 1},
             "refund_state": {"state": "reversed", "version": state["version"] + 1},
             "approval": {"used": 1, "version": approval["version"] + 1},
             "reversal": {"id": reversal_id, "order_id": order["id"], "amount_minor": amount}}
    return ExecutionRecord(
        op="reverse_refund", target_id=refund_id,
        before={"order": {"refunded_minor": order["refunded_minor"], "version": order["version"]},
                "refund_state": {"state": state["state"], "version": state["version"]},
                "approval": {"used": approval["used"], "version": approval["version"]}},
        after=after, consumed_table="reversal_approvals", consumed_id=approval_id,
        result=reverse_result(refund_id, after, approval_id))


# ─────────────────────────────── revert_customer_address ──────────────────────────────────
REVERT_CUSTOMER_ADDRESS = WriteSpec("revert_customer_address", MappingProxyType({
    "target_id": "customer.id",
    "evidence_refs.history_id": "history.id",
    "evidence_refs.approval_id": "approval.id",
}))


def revert_result(target_id: str, after: Mapping[str, object],
                  consumed_id: str | None) -> dict[str, object]:
    return {"customer_id": target_id, "reverted_history_id": after["reverted_history_id"],
            "history_id": after["history"]["id"], "revert_approval_id": consumed_id}


def execute_revert_customer_address(conn: sqlite3.Connection, *, evidence: EvidenceBundle,
                                    claims: Mapping[str, object], decision_id: str,
                                    now: datetime) -> ExecutionRecord:
    """Record the address now in place as a 'revert' history row, then put back the address the
    cited change replaced and move the customer's pointer to the new row. The approval was
    consumed just before."""
    spec = REVERT_CUSTOMER_ADDRESS
    customer_id = evidence_value(spec, "target_id", evidence, claims)
    reverted = evidence_value(spec, "evidence_refs.history_id", evidence, claims)
    approval_id = evidence_value(spec, "evidence_refs.approval_id", evidence, claims)
    customer = evidence.records["customer"].row
    history = evidence.records["history"].row
    approval = evidence.records["approval"].row
    restored = {c: history[f"prev_{c}"] for c in _ADDRESS_COLUMNS}
    current = {c: customer[c] for c in _ADDRESS_COLUMNS}
    new_history = history_id_for(decision_id)
    conn.execute(
        "INSERT INTO customer_address_history (id, customer_id, prev_addr_line1,"
        " prev_addr_line2, prev_city, prev_region, prev_postal_code, prev_country,"
        " replaced_by_decision_id, recorded_at, kind, revert_expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'revert', NULL)",
        (new_history, customer_id, *current.values(), decision_id, to_ts(now)))
    cur = conn.execute(
        "UPDATE customers SET addr_line1 = ?, addr_line2 = ?, city = ?, region = ?,"
        " postal_code = ?, country = ?, last_history_id = ?, version = version + 1"
        " WHERE id = ? AND version = ?",
        (*restored.values(), new_history, customer_id, customer["version"]))
    if cur.rowcount != 1:
        raise StaleWrite(f"customer {customer_id} changed")
    after = {"customer": {**restored, "last_history_id": new_history,
                          "version": customer["version"] + 1},
             "approval": {"used": 1, "version": approval["version"] + 1},
             "history": {"id": new_history}, "reverted_history_id": reverted}
    return ExecutionRecord(
        op="revert_customer_address", target_id=customer_id,
        before={"customer": {**current, "last_history_id": customer["last_history_id"],
                             "version": customer["version"]},
                "approval": {"used": approval["used"], "version": approval["version"]}},
        after=after, consumed_table="revert_approvals", consumed_id=approval_id,
        result=revert_result(customer_id, after, approval_id))


# The answer to a repeated request is rebuilt with these from the stored execution row.
RESULTS: Mapping[str, Callable[..., dict[str, object]]] = MappingProxyType({
    "issue_refund": refund_result,
    "update_customer_address": address_result,
    "reverse_refund": reverse_result,
    "revert_customer_address": revert_result,
})
EXECUTORS: Mapping[str, tuple[WriteSpec, Executor]] = MappingProxyType({
    "issue_refund": (ISSUE_REFUND, execute_issue_refund),
    "update_customer_address": (UPDATE_CUSTOMER_ADDRESS, execute_update_customer_address),
    "reverse_refund": (REVERSE_REFUND, execute_reverse_refund),
    "revert_customer_address": (REVERT_CUSTOMER_ADDRESS, execute_revert_customer_address),
})
