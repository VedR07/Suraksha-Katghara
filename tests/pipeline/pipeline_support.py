"""Shared helpers for the M4a pipeline tests (proposals, state snapshots, invariants)."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path

from anglers_guardrail.audit.integrity import invariant_violations
from anglers_guardrail.clock import to_ts
from anglers_guardrail.controller import controller
from anglers_guardrail.db.connections import integrity_read_conn
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from conftest import NOW

_approval_numbers = iter(range(6001, 7000))


def refund(target: str = F.ORDER_A, amount: int = 500_000, approval: str | None = F.APPROVAL_A,
           currency: str = "INR", **extra) -> str:
    body = {"op": "issue_refund", "target_id": target,
            "params": {"amount_minor": amount, "currency": currency},
            "evidence_refs": {} if approval is None else {"approval_id": approval}}
    body.update(extra)
    return json.dumps(body)


def add_approval(raw, order: str = F.ORDER_A, max_amount: int = 500_000, *,
                 expires_in: timedelta = timedelta(days=7), approver: str = F.MANAGER) -> str:
    approval_id = f"APR-{next(_approval_numbers)}"
    raw.execute(
        "INSERT INTO approvals (id, operation, order_id, currency, max_amount_minor, approved_by,"
        " issued_at, expires_at) VALUES (?, 'issue_refund', ?, 'INR', ?, ?, ?, ?)",
        (approval_id, order, max_amount, approver, to_ts(NOW - timedelta(days=1)),
         to_ts(NOW + expires_in)))
    return approval_id


def state(raw) -> dict[str, object]:
    """Business and audit state that a blocked or rolled-back run must leave unchanged."""
    q = lambda sql: raw.execute(sql).fetchall()  # noqa: E731
    return {
        "approvals": q("SELECT id, used, used_by_decision_id, version FROM approvals ORDER BY id"),
        "orders": q("SELECT id, refunded_minor, version FROM orders ORDER BY id"),
        "refunds": q("SELECT id, order_id, amount_minor FROM refunds ORDER BY id"),
        "executions": q("SELECT decision_id FROM executions ORDER BY decision_id"),
    }


def decision(raw, decision_id: str) -> dict[str, object] | None:
    cur = raw.execute("SELECT * FROM decisions WHERE decision_id = ?", (decision_id,))
    row = cur.fetchone()
    if row is None:
        return None
    return {d[0]: (json.loads(v) if d[0].endswith("_json") and v is not None else v)
            for d, v in zip(cur.description, row, strict=True)}


def assert_invariants(db: Path) -> None:
    conn = integrity_read_conn(db)
    try:
        assert invariant_violations(conn) == []
    finally:
        conn.close()


def at_stage(monkeypatch, stage: str, action) -> list[str]:
    """Run `action` once when the controller reaches `stage`."""
    seen: list[str] = []

    def hook(name: str) -> None:
        if name == stage and not seen:
            seen.append(name)
            action()

    monkeypatch.setattr(controller, "_checkpoint", hook)
    return seen
