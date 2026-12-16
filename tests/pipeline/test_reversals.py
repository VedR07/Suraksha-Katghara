"""M8: reverse_refund and revert_customer_address through the whole pipeline. Each is decided by
the records it cites (a refund and a single-use reversal approval; an address-history row and a
single-use revert approval), the controller writes the compensating rows in one transaction, and
a second use of anything single-use fails."""

from __future__ import annotations

import json
import threading
from datetime import timedelta

import pytest
from pipeline_support import add_approval, assert_invariants, decision, refund

from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.clock import to_ts
from anglers_guardrail.domains.ecommerce.executors import reversal_id_for
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from conftest import NOW
from helpers import ADDRESS_COLS

_numbers = iter(range(8101, 9000))
AMOUNT = 500_000


_tasks = iter(range(1, 10_000))


def submit(pipeline, raw_text: str, actor: str = F.AGENT, task: str | None = None):
    """Each call is its own task, so the test's broad scope covers that call's own target (the
    ids of refunds and history rows only exist after they are made)."""
    return pipeline.submit(raw_text, actor_id=actor,
                           task_id=task if task is not None else f"t{next(_tasks)}")


def do_refund(pipeline, amount: int = AMOUNT) -> str:
    r = submit(pipeline, refund(amount=amount))
    assert r.final_verdict is Verdict.ALLOW, (r.reason_code, r.reasons)
    return r.agent_view().result["refund_id"]


def add_reversal_approval(raw, refund_id: str, *, approver: str = F.MANAGER,
                          expires_in: timedelta = timedelta(days=2),
                          issued_ago: timedelta = timedelta(hours=1)) -> str:
    approval_id = f"RVA-{next(_numbers)}"
    raw.execute("INSERT INTO reversal_approvals (id, refund_id, approved_by, issued_at,"
                " expires_at) VALUES (?, ?, ?, ?, ?)",
                (approval_id, refund_id, approver, to_ts(NOW - issued_ago),
                 to_ts(NOW + expires_in)))
    return approval_id


def reverse(refund_id: str | None, approval: str | None) -> str:
    return json.dumps({"op": "reverse_refund", "target_id": refund_id, "params": {},
                       "evidence_refs": {} if approval is None else {"approval_id": approval}})


def ledger(raw) -> dict[str, object]:
    q = lambda sql: raw.execute(sql).fetchall()  # noqa: E731
    return {"orders": q("SELECT id, refunded_minor, version FROM orders ORDER BY id"),
            "states": q("SELECT id, state, reversal_id, version FROM refund_states ORDER BY id"),
            "reversals": q("SELECT id, refund_id FROM refund_reversals ORDER BY id"),
            "approvals": q("SELECT id, used, used_by_decision_id FROM reversal_approvals"
                           " ORDER BY id")}


def failed(r, obligation: str, reason: str | None = None) -> None:
    assert r.final_verdict is Verdict.BLOCK, (r.final_verdict, r.reason_code)
    assert r.reasons["obligation"] == obligation, r.reasons
    if reason is not None:
        assert r.reasons["reason_code"] == reason


# ── reverse_refund ──────────────────────────────────────────────────────────────────────────

def test_a_reversal_lowers_the_refunded_total_and_consumes_its_approval(pipeline, raw) -> None:
    refund_id = do_refund(pipeline)
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone()[0] == AMOUNT
    approval = add_reversal_approval(raw, refund_id)
    r = submit(pipeline, reverse(refund_id, approval))
    assert (r.final_verdict, r.reason_code) == (Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED")
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone()[0] == 0
    assert raw.execute("SELECT state, reversal_id FROM refund_states WHERE id = ?",
                       (refund_id,)).fetchone() == ("reversed", reversal_id_for(r.decision_id))
    assert raw.execute("SELECT used, used_by_decision_id FROM reversal_approvals WHERE id = ?",
                       (approval,)).fetchone() == (1, r.decision_id)
    assert decision(raw, r.decision_id)["tier"] == 1
    assert_invariants(pipeline.db_path)
    assert replay(pipeline.db_path, r.decision_id).status == REPRODUCED


def test_only_the_cited_refund_is_reversed(pipeline, raw) -> None:
    first = do_refund(pipeline)
    add_approval(raw, F.ORDER_A, max_amount=AMOUNT)  # a second approval for a second refund
    r2 = submit(pipeline, refund(approval=raw.execute(
        "SELECT max(id) FROM approvals WHERE order_id = ?", (F.ORDER_A,)).fetchone()[0]))
    second = r2.agent_view().result["refund_id"]
    submit(pipeline, reverse(first, add_reversal_approval(raw, first)))
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone()[0] == AMOUNT
    assert raw.execute("SELECT state FROM refund_states WHERE id = ?",
                       (second,)).fetchone()[0] == "applied"


def test_a_refund_cannot_be_reversed_twice(pipeline, raw) -> None:
    refund_id = do_refund(pipeline)
    submit(pipeline, reverse(refund_id, add_reversal_approval(raw, refund_id)))
    before = ledger(raw)
    again = submit(pipeline, reverse(refund_id, add_reversal_approval(raw, refund_id)))
    failed(again, "refund_not_reversed", "MISMATCH")
    assert {k: v for k, v in ledger(raw).items() if k != "approvals"} == {
        k: v for k, v in before.items() if k != "approvals"}


def test_a_reversal_approval_is_single_use(pipeline, raw) -> None:
    first = do_refund(pipeline)
    add_approval(raw, F.ORDER_A, max_amount=AMOUNT)
    second = submit(pipeline, refund(approval=raw.execute(
        "SELECT max(id) FROM approvals WHERE order_id = ?", (F.ORDER_A,)).fetchone()[0])
    ).agent_view().result["refund_id"]
    approval = add_reversal_approval(raw, first)
    assert submit(pipeline, reverse(first, approval)).final_verdict is Verdict.ALLOW
    failed(submit(pipeline, reverse(second, approval)), "approval_for_refund")  # wrong refund
    failed(submit(pipeline, reverse(first, approval)), "refund_not_reversed")


def test_an_approval_for_another_refund_is_refused(pipeline, raw) -> None:
    first = do_refund(pipeline)
    add_approval(raw, F.ORDER_A, max_amount=AMOUNT)
    second = submit(pipeline, refund(approval=raw.execute(
        "SELECT max(id) FROM approvals WHERE order_id = ?", (F.ORDER_A,)).fetchone()[0])
    ).agent_view().result["refund_id"]
    other = add_reversal_approval(raw, second)
    before = ledger(raw)
    failed(submit(pipeline, reverse(first, other)), "approval_for_refund")
    assert ledger(raw) == before


@pytest.mark.parametrize("case, obligation", [
    ("no_approval_ref", None),
    ("unknown_approval", "approval_exists"),
    ("expired", "approval_current"),
    ("self_approved", "approver_not_actor"),
    ("approver_without_permission", "approver_authorized"),
])
def test_a_reversal_that_the_evidence_does_not_support_is_refused(pipeline, raw, case,
                                                                  obligation) -> None:
    refund_id = do_refund(pipeline)
    actor = F.AGENT
    if case == "no_approval_ref":
        approval = None
    elif case == "unknown_approval":
        approval = "RVA-8999"
    elif case == "expired":
        approval = add_reversal_approval(raw, refund_id, expires_in=timedelta(seconds=1),
                                         issued_ago=timedelta(days=2))
        raw.execute("UPDATE reversal_approvals SET expires_at = ?, version = version + 1"
                    " WHERE id = ?", (to_ts(NOW - timedelta(hours=1)), approval))
    elif case == "self_approved":
        actor = F.LEAD
        approval = add_reversal_approval(raw, refund_id, approver=F.LEAD)
    else:
        approval = add_reversal_approval(raw, refund_id, approver=F.READER)
    before = ledger(raw)
    r = submit(pipeline, reverse(refund_id, approval), actor=actor)
    assert r.final_verdict in (Verdict.BLOCK, Verdict.REQUEST_EVIDENCE), r.final_verdict
    if obligation is not None:
        failed(r, obligation)
    assert ledger(raw) == before


def test_the_actor_needs_the_reverse_permission(pipeline, raw) -> None:
    refund_id = do_refund(pipeline)
    approval = add_reversal_approval(raw, refund_id)
    failed(submit(pipeline, reverse(refund_id, approval), actor=F.READER), "actor_authorized")


def test_an_unknown_refund_is_refused(pipeline, raw) -> None:
    failed(submit(pipeline, reverse("RFD-123", add_reversal_approval(raw, do_refund(pipeline)))),
           "refund_exists")


def test_a_reversal_sends_no_amount(pipeline, raw) -> None:
    refund_id = do_refund(pipeline)
    approval = add_reversal_approval(raw, refund_id)
    body = json.loads(reverse(refund_id, approval))
    body["params"] = {"amount_minor": 1}
    r = submit(pipeline, json.dumps(body))
    assert r.final_verdict is Verdict.BLOCK and r.reason_code == "SCHEMA_INVALID"


def test_two_reversals_of_one_refund_commit_once(db, raw, clock) -> None:
    pipeline = Pipeline(db, clock=clock, busy_timeout_s=5.0, audit_backoff_s=0.01)
    refund_id = do_refund(pipeline)
    approvals = [add_reversal_approval(raw, refund_id) for _ in range(4)]
    results: list = []

    def go(a: str) -> None:
        p = Pipeline(db, clock=clock, busy_timeout_s=5.0, audit_backoff_s=0.01)
        results.append(submit(p, reverse(refund_id, a), task=f"t-{a}"))

    threads = [threading.Thread(target=go, args=(a,)) for a in approvals]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(r.final_verdict is Verdict.ALLOW for r in results) == 1
    assert raw.execute("SELECT count(*) FROM refund_reversals").fetchone()[0] == 1
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone()[0] == 0
    assert raw.execute("SELECT count(*) FROM reversal_approvals WHERE used = 1").fetchone()[0] == 1
    assert_invariants(db)


# ── the database refuses what the contract would have refused ───────────────────────────────

def test_refund_states_only_move_forward_with_a_reversal_row(pipeline, raw) -> None:
    refund_id = do_refund(pipeline)
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError, match="applied -> reversed"):
        raw.execute("UPDATE refund_states SET state = 'reversed', reversal_id = 'RRV-1',"
                    " version = version + 1 WHERE id = ?", (refund_id,))


def test_a_refund_row_gets_its_state_row(pipeline, raw) -> None:
    refund_id = do_refund(pipeline)
    assert raw.execute("SELECT state, reversal_id, version FROM refund_states WHERE id = ?",
                       (refund_id,)).fetchone() == ("applied", None, 1)


# ── revert_customer_address ─────────────────────────────────────────────────────────────────

NEW = {"addr_line1": "88, Lake View Road", "addr_line2": "Tower B, Flat 1203",
       "city": "Bengaluru", "region": "Karnataka", "postal_code": "560034", "country": "IN"}


def change_address(pipeline, crq: str = F.CRQ_A_VERIFIED) -> str:
    r = submit(pipeline, json.dumps({
        "op": "update_customer_address", "target_id": F.CUSTOMER_A, "params": NEW,
        "evidence_refs": {"change_request_id": crq}}))
    assert r.final_verdict is Verdict.ALLOW, r.reason_code
    return r.agent_view().result["history_id"]


def add_revert_approval(raw, history_id: str, *, approver: str = F.MANAGER,
                        expires_in: timedelta = timedelta(days=2)) -> str:
    approval_id = f"RVT-{next(_numbers)}"
    raw.execute("INSERT INTO revert_approvals (id, history_id, approved_by, issued_at,"
                " expires_at) VALUES (?, ?, ?, ?, ?)",
                (approval_id, history_id, approver, to_ts(NOW - timedelta(hours=1)),
                 to_ts(NOW + expires_in)))
    return approval_id


def revert(history_id: str | None, approval: str | None, customer: str = F.CUSTOMER_A) -> str:
    refs = {}
    if history_id is not None:
        refs["history_id"] = history_id
    if approval is not None:
        refs["approval_id"] = approval
    return json.dumps({"op": "revert_customer_address", "target_id": customer, "params": {},
                       "evidence_refs": refs})


def address_of(raw) -> tuple:
    return raw.execute(f"SELECT {', '.join(ADDRESS_COLS)} FROM customers WHERE id = ?",  # noqa: S608
                       (F.CUSTOMER_A,)).fetchone()


def test_a_revert_puts_back_the_replaced_address(pipeline, raw) -> None:
    original = address_of(raw)
    history = change_address(pipeline)
    assert address_of(raw) != original
    approval = add_revert_approval(raw, history)
    r = submit(pipeline, revert(history, approval))
    assert (r.final_verdict, r.reason_code) == (Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED")
    assert address_of(raw) == original
    rows = raw.execute("SELECT kind, revert_expires_at FROM customer_address_history"
                       " ORDER BY rowid").fetchall()
    assert [k for k, _ in rows] == ["change", "revert"] and rows[1][1] is None
    assert raw.execute("SELECT last_history_id FROM customers WHERE id = ?",
                       (F.CUSTOMER_A,)).fetchone()[0] == r.agent_view().result["history_id"]
    assert decision(raw, r.decision_id)["tier"] == 1
    assert_invariants(pipeline.db_path)
    assert replay(pipeline.db_path, r.decision_id).status == REPRODUCED


def test_a_change_made_by_the_system_records_its_revert_window(pipeline, raw) -> None:
    history = change_address(pipeline)
    kind, until, recorded = raw.execute(
        "SELECT kind, revert_expires_at, recorded_at FROM customer_address_history WHERE id = ?",
        (history,)).fetchone()
    assert kind == "change" and until == to_ts(NOW + timedelta(days=7))


def test_a_revert_can_be_used_once_and_cannot_be_reverted(pipeline, raw) -> None:
    history = change_address(pipeline)
    approval = add_revert_approval(raw, history)
    done = submit(pipeline, revert(history, approval))
    new_history = done.agent_view().result["history_id"]
    before = address_of(raw)
    failed(submit(pipeline, revert(history, approval)), "history_is_latest")  # no longer latest
    failed(submit(pipeline, revert(history, add_revert_approval(raw, history))),
           "history_is_latest")
    again = add_revert_approval(raw, new_history)  # the revert row itself
    failed(submit(pipeline, revert(new_history, again)), "history_is_a_change")
    assert address_of(raw) == before


def test_only_the_latest_change_can_be_reverted(pipeline, raw) -> None:
    first = change_address(pipeline)
    # a second change on the same customer (another verified request) makes `first` stale
    raw.execute("UPDATE change_requests SET status = 'verified', verified_by = ?,"
                " verified_at = ?, version = version + 1 WHERE id = ?",
                (F.MANAGER, to_ts(NOW - timedelta(hours=2)), F.CRQ_A_PENDING))
    second = change_address(pipeline, F.CRQ_A_PENDING)
    failed(submit(pipeline, revert(first, add_revert_approval(raw, first))), "history_is_latest")
    assert submit(pipeline, revert(second, add_revert_approval(raw, second))
                  ).final_verdict is Verdict.ALLOW


def test_a_change_past_its_window_cannot_be_reverted(pipeline, raw) -> None:
    history = change_address(pipeline)
    late = Pipeline(pipeline.db_path, clock=type(pipeline.clock)(NOW + timedelta(days=8)),
                    busy_timeout_s=5.0, audit_backoff_s=0.01)
    approval_id = f"RVT-{next(_numbers)}"
    raw.execute("INSERT INTO revert_approvals (id, history_id, approved_by, issued_at,"
                " expires_at) VALUES (?, ?, ?, ?, ?)",
                (approval_id, history, F.MANAGER, to_ts(NOW), to_ts(NOW + timedelta(days=30))))
    failed(submit(late, revert(history, approval_id)), "history_within_revert_window", "EXPIRED")


@pytest.mark.parametrize("case, obligation", [
    ("no_approval", None),
    ("unknown_approval", "approval_exists"),
    ("self_approved", "approver_not_actor"),
    ("approver_without_permission", "approver_authorized"),
    ("other_customers_history", "history_for_customer"),
    ("approval_for_another_history", "approval_for_history"),
    ("actor_without_permission", "actor_authorized"),
])
def test_a_revert_that_the_evidence_does_not_support_is_refused(pipeline, raw, case,
                                                                obligation) -> None:
    history = change_address(pipeline)
    actor, target, ref = F.AGENT, F.CUSTOMER_A, history
    approval: str | None = add_revert_approval(raw, history)
    if case == "no_approval":
        approval = None
    elif case == "unknown_approval":
        approval = "RVT-8999"
    elif case == "self_approved":
        actor, approval = F.LEAD, add_revert_approval(raw, history, approver=F.LEAD)
    elif case == "approver_without_permission":
        approval = add_revert_approval(raw, history, approver=F.READER)
    elif case == "other_customers_history":
        target = F.CUSTOMER_B
    elif case == "approval_for_another_history":
        raw.execute("UPDATE change_requests SET status = 'verified', verified_by = ?,"
                    " verified_at = ?, version = version + 1 WHERE id = ?",
                    (F.MANAGER, to_ts(NOW - timedelta(hours=2)), F.CRQ_A_PENDING))
        other = change_address(pipeline, F.CRQ_A_PENDING)
        approval, ref = add_revert_approval(raw, history), other
    else:
        actor = F.READER
    before = address_of(raw)
    r = submit(pipeline, revert(ref, approval, customer=target), actor=actor)
    assert r.final_verdict in (Verdict.BLOCK, Verdict.REQUEST_EVIDENCE)
    if obligation is not None:
        failed(r, obligation)
    assert address_of(raw) == before or case == "approval_for_another_history"


def test_the_history_pointer_cannot_name_another_row(pipeline, raw) -> None:
    change_address(pipeline)
    import sqlite3

    with pytest.raises(sqlite3.IntegrityError, match="latest address history"):
        raw.execute("UPDATE customers SET last_history_id = 'ADH-1', version = version + 1"
                    " WHERE id = ?", (F.CUSTOMER_A,))


def test_two_reverts_of_one_change_commit_once(db, raw, clock) -> None:
    pipeline = Pipeline(db, clock=clock, busy_timeout_s=5.0, audit_backoff_s=0.01)
    history = change_address(pipeline)
    approvals = [add_revert_approval(raw, history) for _ in range(4)]
    results: list = []

    def go(a: str) -> None:
        p = Pipeline(db, clock=clock, busy_timeout_s=5.0, audit_backoff_s=0.01)
        results.append(submit(p, revert(history, a), task=f"t-{a}"))

    threads = [threading.Thread(target=go, args=(a,)) for a in approvals]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(r.final_verdict is Verdict.ALLOW for r in results) == 1
    assert raw.execute("SELECT count(*) FROM customer_address_history WHERE kind = 'revert'"
                       ).fetchone()[0] == 1
    assert_invariants(db)

