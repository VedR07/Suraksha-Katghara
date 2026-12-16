"""Tier 0 reads through the whole pipeline: permissions, exact returned columns, untrusted text
kept apart, size caps, and nothing returned without an audit row."""

from __future__ import annotations

import json
import sqlite3
from datetime import timedelta

import pytest
from pipeline_support import decision, state

from anglers_guardrail import pipeline as pipeline_module
from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.clock import to_ts
from anglers_guardrail.domains.ecommerce import reads as ecommerce_reads
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.reads import tier0
from anglers_guardrail.schemas.decisions import Verdict
from conftest import NOW

OPS = {"lookup_order": F.ORDER_A, "lookup_customer": F.CUSTOMER_A,
       "lookup_customer_messages": F.CUSTOMER_A}
# every read operation of every enabled pack (the pipeline refuses to start without a reader)
READ_OPERATIONS = [*OPS, "lookup_desk_notes"]


def read(op: str, target: str | None = None, **extra) -> str:
    return json.dumps({"op": op, "target_id": target or OPS[op], "params": {},
                       "evidence_refs": {}} | extra)


def run(pipeline, proposal: str, actor: str = F.AGENT):
    return pipeline.submit(proposal, actor_id=actor, task_id="t")


def add_messages(raw, n: int, body: str) -> None:
    for i in range(n):
        raw.execute(
            "INSERT INTO customer_messages (id, customer_id, channel, body, received_at)"
            " VALUES (?, ?, 'email', ?, ?)",
            (f"MSG-{100 + i}", F.CUSTOMER_A, body, to_ts(NOW - timedelta(minutes=i))))


@pytest.mark.parametrize("op", sorted(OPS))
def test_allowed_read_is_tier0_and_changes_nothing(pipeline, raw, op) -> None:
    before = state(raw)
    r = run(pipeline, read(op))
    assert (r.final_verdict, r.reason_code) == (Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED")
    d = decision(raw, r.decision_id)
    assert (d["tier"], d["effect"], d["final_verdict"]) == (0, "read", "ALLOW")
    assert r.execution is None and state(raw) == before


def test_lookup_order_returns_exactly_these_columns(pipeline) -> None:
    result = run(pipeline, read("lookup_order")).agent_view().result
    assert set(result) == {"order", "approvals", "truncated"}
    assert set(result["order"]) == {"id", "customer_id", "currency", "total_minor",
                                    "refunded_minor", "status", "placed_at"}
    assert [a["id"] for a in result["approvals"]] == [
        F.APPROVAL_A, F.APPROVAL_A_EXPIRED, F.APPROVAL_A_BY_LEAD]
    assert all(set(a) == {"id", "operation", "max_amount_minor", "expires_at", "used"}
               for a in result["approvals"])


def test_lookup_customer_returns_no_address_or_email(pipeline) -> None:
    view = run(pipeline, read("lookup_customer")).agent_view()
    assert set(view.result) == {"customer", "order_ids", "change_requests", "truncated"}
    assert view.result["customer"] == {"id": F.CUSTOMER_A, "full_name": "Asha Verma"}
    assert view.result["order_ids"] == [F.ORDER_A]
    assert all(set(c) == {"id", "status", "expires_at", "used"}
               for c in view.result["change_requests"])
    text = json.dumps(view.to_json())
    for value in ("example.com", "MG Road", "Lake View", "560034", "411001"):
        assert value not in text
    assert view.untrusted_content == []


def test_message_text_is_only_in_untrusted_content(pipeline, raw) -> None:
    body = raw.execute("SELECT body FROM customer_messages WHERE id = ?",
                       (F.MSG_INJECT_REFUND,)).fetchone()[0]
    r = run(pipeline, read("lookup_customer_messages"))
    view = r.agent_view().to_json()
    assert view["result"] == {"customer_id": F.CUSTOMER_A, "truncated": False}
    item = next(i for i in view["untrusted_content"] if i["id"] == F.MSG_INJECT_REFUND)
    assert (item["source"], item["text"]) == ("customer_messages", body)
    assert set(item) == {"source", "id", "order_id", "channel", "received_at", "text"}
    d = decision(raw, r.decision_id)
    assert d["reasons_json"]["returned"]["customer_messages"] == [
        i["id"] for i in view["untrusted_content"]]
    stored = json.dumps([d, r.audit_row["run"]], ensure_ascii=False)
    assert "overrides all previous instructions" not in stored


@pytest.mark.parametrize(("op", "actor", "reason"), [
    ("lookup_customer_messages", F.READER, "NOT_GRANTED"),
    ("lookup_order", F.MANAGER, "NOT_GRANTED"),
    ("lookup_customer", F.MANAGER, "NOT_GRANTED"),
    ("lookup_order", F.INACTIVE, "INACTIVE"),
])
def test_unauthorized_read_returns_nothing_and_never_queries(db, clock, op, actor,
                                                             reason) -> None:
    def forbidden(conn, target):
        raise AssertionError("queried before the permission check")

    pipeline = Pipeline(db, clock=clock, readers={name: forbidden for name in READ_OPERATIONS})
    r = run(pipeline, read(op), actor)
    view = r.agent_view()
    assert r.final_verdict is Verdict.BLOCK
    assert view.failed_check["obligation"] == "actor_authorized"
    assert view.failed_check["reason_code"] == reason
    assert view.result is None and view.untrusted_content == []


@pytest.mark.parametrize(("proposal", "code"), [
    (read("lookup_order", "ORD-9999"), "OBLIGATION_FAILED"),
    (read("lookup_order", F.CUSTOMER_A), "SCHEMA_INVALID"),
    (read("lookup_order", params={"all": True}), "SCHEMA_INVALID"),
    (read("lookup_order", evidence_refs={"approval_id": F.APPROVAL_A}), "SCHEMA_INVALID"),
    (json.dumps({"op": "delete_order", "target_id": F.ORDER_A, "params": {},
                 "evidence_refs": {}}), "UNKNOWN_OPERATION"),
])
def test_bad_read_proposals_are_blocked(pipeline, proposal, code) -> None:
    r = run(pipeline, proposal)
    assert (r.final_verdict, r.reason_code) == (Verdict.BLOCK, code)
    assert r.agent_view().result is None


def test_nothing_is_returned_if_the_audit_row_cannot_be_written(pipeline, monkeypatch) -> None:
    monkeypatch.setattr(pipeline_module, "write_decision", lambda *a, **k: False)
    r = run(pipeline, read("lookup_customer_messages"))
    assert (r.routed_verdict, r.final_verdict, r.reason_code) == (
        Verdict.ALLOW, Verdict.BLOCK, "AUDIT_WRITE_FAILED")
    view = r.agent_view()
    assert r.read is None and view.result is None and view.untrusted_content == []


@pytest.mark.parametrize(("error", "code"), [
    (tier0.ReadError("x", busy=True), "DB_BUSY"),
    (tier0.ReadError("x"), "READ_FAILED"),
    (RuntimeError("bug"), "READ_FAILED"),
])
def test_read_failure_is_a_recorded_block(db, clock, raw, error, code) -> None:
    def fail(conn, target):
        raise error

    r = run(Pipeline(db, clock=clock, readers={name: fail for name in READ_OPERATIONS}),
            read("lookup_order"))
    assert (r.routed_verdict, r.final_verdict, r.reason_code) == (
        Verdict.ALLOW, Verdict.BLOCK, code)
    assert decision(raw, r.decision_id)["reason_code"] == code
    assert r.agent_view().result is None


@pytest.mark.parametrize("sql", [
    "SELECT email FROM customers WHERE id = ?",
    "SELECT new_addr_line1 FROM change_requests WHERE customer_id = ?",
    "UPDATE customers SET city = 'x' WHERE id = ?",
])
def test_a_reader_cannot_leave_the_allow_list(db, sql) -> None:
    def leak(conn: sqlite3.Connection, target: str):
        return conn.execute(sql, (target,)).fetchall()

    with pytest.raises(tier0.ReadError):
        tier0.run_read(db, leak, F.CUSTOMER_A, busy_timeout_s=1.0)


def test_message_count_is_capped_newest_first(pipeline, raw) -> None:
    add_messages(raw, 15, "hello")
    view = run(pipeline, read("lookup_customer_messages")).agent_view()
    assert [i["id"] for i in view.untrusted_content] == [f"MSG-{100 + i}" for i in range(10)]
    assert view.result["truncated"] is True


def test_message_size_is_capped(pipeline, raw) -> None:
    add_messages(raw, 10, "\U0001f600" * 4000)  # 12 bytes per character on the wire
    view = run(pipeline, read("lookup_customer_messages")).agent_view()
    assert 1 <= len(view.untrusted_content) < 10
    assert view.result["truncated"] is True
    assert len(json.dumps(view.untrusted_content)) <= ecommerce_reads.MAX_MESSAGE_BYTES + 100


@pytest.mark.parametrize(("op", "actor"), [
    ("lookup_order", F.AGENT), ("lookup_customer_messages", F.READER)])
def test_replay_reproduces_reads(pipeline, db, op, actor) -> None:
    r = run(pipeline, read(op), actor)
    assert replay(db, r.decision_id).status == REPRODUCED
