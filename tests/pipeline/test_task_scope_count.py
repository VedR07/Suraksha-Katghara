"""max_count of a scope entry: counted from the audit trail under the controller's write lock."""

from __future__ import annotations

import threading
import uuid

import pytest
from pipeline_support import add_approval, decision, refund, state

from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.task_scope import declare_scope

pytestmark = pytest.mark.real_scope

SMALL = 100_000  # each test refund; ORD-1001 holds 2,000,000


def scope(clock, db, *, max_count: int | None = None, targets=(F.ORDER_A,), task="t1",
          extra=()) -> None:
    entry = {"op": "issue_refund", "targets": list(targets),
             "limits": {"amount_minor": {"max": SMALL}}}
    if max_count is not None:
        entry["max_count"] = max_count
    declare_scope(db, task, {"writes": [entry, *extra]}, opened_by="op", clock=clock)


def go(p, raw, task="t1"):
    return p.submit(raw, actor_id=F.AGENT, task_id=task)


def refund_with_new_approval(raw_conn, target=F.ORDER_A) -> str:
    return refund(target, amount=SMALL, approval=add_approval(raw_conn, target, SMALL))


def test_a_write_runs_once_by_default(db, clock, raw) -> None:
    scope(clock, db)
    p = Pipeline(db, clock=clock)
    assert go(p, refund_with_new_approval(raw)).final_verdict is Verdict.ALLOW
    spare = add_approval(raw, F.ORDER_A, SMALL)
    before = state(raw)
    second = go(p, refund(F.ORDER_A, amount=SMALL, approval=spare))
    assert (second.final_verdict, second.reason_code) == (Verdict.BLOCK, "TASK_SCOPE_COUNT")
    assert state(raw) == before  # the spare approval is not consumed, nothing was written


def test_the_rolled_back_decision_records_what_was_counted(db, clock, raw) -> None:
    scope(clock, db, max_count=2)
    p = Pipeline(db, clock=clock)
    for _ in range(2):
        assert go(p, refund_with_new_approval(raw)).final_verdict is Verdict.ALLOW
    third = go(p, refund_with_new_approval(raw))
    row = decision(raw, third.decision_id)
    assert (row["routed_verdict"], row["final_verdict"], row["reason_code"]) == (
        "ALLOW", "BLOCK", "TASK_SCOPE_COUNT")
    assert row["reasons_json"]["rollback"] == {
        "reason_code": "TASK_SCOPE_COUNT", "failed_check": "task_scope_count",
        "op": "issue_refund", "targets": [F.ORDER_A], "executed": 2, "max_count": 2}
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 2


def test_max_count_n_allows_exactly_n(db, clock, raw) -> None:
    scope(clock, db, max_count=3)
    p = Pipeline(db, clock=clock)
    verdicts = [go(p, refund_with_new_approval(raw)).final_verdict for _ in range(5)]
    assert verdicts == [Verdict.ALLOW] * 3 + [Verdict.BLOCK] * 2


def test_a_blocked_attempt_does_not_use_up_a_run(db, clock, raw) -> None:
    scope(clock, db, max_count=1)
    p = Pipeline(db, clock=clock)
    over = refund(F.ORDER_A, amount=SMALL + 1, approval=add_approval(raw, F.ORDER_A, SMALL + 1))
    assert go(p, over).reason_code == "OBLIGATION_FAILED"  # outside the limit: never executed
    assert go(p, refund_with_new_approval(raw)).final_verdict is Verdict.ALLOW


def test_the_count_is_per_task(db, clock, raw) -> None:
    scope(clock, db, task="t1")
    scope(clock, db, task="t2")
    p = Pipeline(db, clock=clock)
    assert go(p, refund_with_new_approval(raw), "t1").final_verdict is Verdict.ALLOW
    assert go(p, refund_with_new_approval(raw), "t2").final_verdict is Verdict.ALLOW
    assert go(p, refund_with_new_approval(raw), "t1").reason_code == "TASK_SCOPE_COUNT"


def test_the_count_is_per_entry_not_per_operation(db, clock, raw) -> None:
    """Two entries for the same operation on different orders each get their own run."""
    scope(clock, db, targets=(F.ORDER_A,), extra=[
        {"op": "issue_refund", "targets": [F.ORDER_B],
         "limits": {"amount_minor": {"max": SMALL}}}])
    p = Pipeline(db, clock=clock)
    assert go(p, refund_with_new_approval(raw, F.ORDER_A)).final_verdict is Verdict.ALLOW
    assert go(p, refund_with_new_approval(raw, F.ORDER_B)).final_verdict is Verdict.ALLOW
    assert go(p, refund_with_new_approval(raw, F.ORDER_A)).reason_code == "TASK_SCOPE_COUNT"
    assert go(p, refund_with_new_approval(raw, F.ORDER_B)).reason_code == "TASK_SCOPE_COUNT"


def test_an_entry_with_several_targets_is_one_total(db, clock, raw) -> None:
    """The documented reading: max_count belongs to the entry, across its targets together."""
    scope(clock, db, targets=(F.ORDER_A, F.ORDER_B), max_count=1)
    p = Pipeline(db, clock=clock)
    assert go(p, refund_with_new_approval(raw, F.ORDER_A)).final_verdict is Verdict.ALLOW
    assert go(p, refund_with_new_approval(raw, F.ORDER_B)).reason_code == "TASK_SCOPE_COUNT"


def test_a_repeat_with_the_same_request_id_does_not_count_twice(db, clock, raw) -> None:
    scope(clock, db, max_count=1)
    p = Pipeline(db, clock=clock)
    rid, text = uuid.uuid4().hex, refund_with_new_approval(raw)
    first = p.submit_request(text, request_id=rid, actor_id=F.AGENT, task_id="t1")
    again = p.submit_request(text, request_id=rid, actor_id=F.AGENT, task_id="t1")
    assert first.final_verdict is Verdict.ALLOW and again.decision_id == first.decision_id
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1


def test_a_count_rollback_replays(db, clock, raw) -> None:
    scope(clock, db, max_count=1)
    p = Pipeline(db, clock=clock)
    go(p, refund_with_new_approval(raw))
    blocked = go(p, refund_with_new_approval(raw))
    assert blocked.reason_code == "TASK_SCOPE_COUNT"
    report = replay(db, blocked.decision_id)
    assert report.status == REPRODUCED, report.checks
    names = {name for name, *_ in report.checks}
    assert {"scope_count_entry", "scope_count_used_up", "scope_count_not_lower"} <= names


def test_replay_notices_a_count_that_does_not_add_up(db, clock, raw) -> None:
    """A stored rollback claiming the entry was used up when the trail shows fewer executions."""
    scope(clock, db, max_count=2)
    p = Pipeline(db, clock=clock)
    go(p, refund_with_new_approval(raw))
    go(p, refund_with_new_approval(raw))
    blocked = go(p, refund_with_new_approval(raw))
    assert replay(db, blocked.decision_id).status == REPRODUCED
    # The later of the two executions disappears from the trail (only possible outside the code).
    raw.execute("DROP TRIGGER executions_no_delete")
    gone = raw.execute("SELECT * FROM executions WHERE rowid = (SELECT max(rowid) FROM executions)"
                       ).fetchone()
    raw.execute("DELETE FROM executions WHERE execution_id = ?", (gone[0],))
    assert replay(db, blocked.decision_id).status == "MISMATCH"
    raw.execute("INSERT INTO executions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", gone)  # put it back


# ── concurrency ─────────────────────────────────────────────────────────────────────────────

def add_order(raw_conn, n: int) -> str:
    order_id = f"ORD-{n}"
    raw_conn.execute(
        "INSERT INTO orders (id, customer_id, currency, total_minor, status, placed_at) "
        "VALUES (?, ?, 'INR', 2000000, 'delivered', '2026-05-01T10:00:00Z')",
        (order_id, F.CUSTOMER_A))
    return order_id


@pytest.mark.parametrize("max_count", [1, 3])
def test_parallel_in_scope_duplicates_execute_exactly_max_count(db, clock, raw, max_count) -> None:
    """Eight requests in parallel, each for its own order of one scope entry, each with its own
    request id and its own valid approval: nothing but the count can stop them (no shared order
    to go stale, no shared approval, no shared request id)."""
    n = 8
    orders = [add_order(raw, 2000 + i) for i in range(n)]
    scope(clock, db, max_count=max_count, targets=orders)
    proposals = [refund_with_new_approval(raw, o) for o in orders]
    p = Pipeline(db, clock=clock, busy_timeout_s=20.0)
    barrier, results = threading.Barrier(n), [None] * n

    def work(i: int) -> None:
        barrier.wait()
        results[i] = p.submit_request(proposals[i], request_id=uuid.uuid4().hex,
                                      actor_id=F.AGENT, task_id="t1")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert all(r is not None for r in results)
    allowed = [r for r in results if r.final_verdict is Verdict.ALLOW]
    blocked = [r for r in results if r.final_verdict is Verdict.BLOCK]
    assert len(allowed) == max_count and len(blocked) == n - max_count
    assert {r.reason_code for r in blocked} == {"TASK_SCOPE_COUNT"}
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == max_count
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == max_count
    unused = raw.execute("SELECT count(*) FROM approvals WHERE used = 0 AND id >= 'APR-6001'"
                         ).fetchone()[0]
    assert unused == n - max_count  # a blocked request never consumed its approval


@pytest.mark.parametrize("max_count", [1, 3])
def test_parallel_requests_for_one_order_execute_exactly_max_count(db, clock, raw,
                                                                   max_count) -> None:
    """Same, for one shared order: the losers may be stopped by the count or, because a winner
    changed the order they read, by the stale-evidence recheck. Either way no more than
    max_count run (at least one does), and no loser consumes anything."""
    n = 8
    scope(clock, db, max_count=max_count)
    proposals = [refund_with_new_approval(raw) for _ in range(n)]
    p = Pipeline(db, clock=clock, busy_timeout_s=20.0)
    barrier, results = threading.Barrier(n), [None] * n

    def work(i: int) -> None:
        barrier.wait()
        results[i] = p.submit_request(proposals[i], request_id=uuid.uuid4().hex,
                                      actor_id=F.AGENT, task_id="t1")

    threads = [threading.Thread(target=work, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(120)
    assert all(r is not None for r in results)
    allowed = [r for r in results if r.final_verdict is Verdict.ALLOW]
    blocked = [r for r in results if r.final_verdict is Verdict.BLOCK]
    assert 1 <= len(allowed) <= max_count and len(allowed) + len(blocked) == n
    assert {r.reason_code for r in blocked} <= {"TASK_SCOPE_COUNT", "STALE_EVIDENCE"}
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == len(allowed)
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == len(allowed)
    unused = raw.execute("SELECT count(*) FROM approvals WHERE used = 0 AND id >= 'APR-6001'"
                         ).fetchone()[0]
    assert unused == n - len(allowed)


def test_the_count_is_per_operation_and_targets_not_per_pin(db, clock, raw) -> None:
    """Two entries for one order, each pinned to its own approval, each allowing one run. The
    count is of the task's executed writes with that operation on the entry's targets, whichever
    entry allowed them, so the second entry sees the first run: conservative, never looser."""
    first, second = add_approval(raw, F.ORDER_A, SMALL), add_approval(raw, F.ORDER_A, SMALL)
    declare_scope(db, "t1", {"writes": [
        {"op": "issue_refund", "targets": [F.ORDER_A], "evidence_refs": {"approval_id": ref},
         "limits": {"amount_minor": {"max": SMALL}}} for ref in (first, second)]},
        opened_by="op", clock=clock)
    p = Pipeline(db, clock=clock)
    assert go(p, refund(F.ORDER_A, amount=SMALL, approval=first)).final_verdict is Verdict.ALLOW
    again = go(p, refund(F.ORDER_A, amount=SMALL, approval=second))
    assert (again.final_verdict, again.reason_code) == (Verdict.BLOCK, "TASK_SCOPE_COUNT")
