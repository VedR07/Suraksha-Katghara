"""Concurrent double spend: one approval, many simultaneous submissions (threads and
processes); two approvals whose sum exceeds the remaining balance. Exactly one executes."""

from __future__ import annotations

import multiprocessing
import threading
from collections import Counter

from pipeline_support import add_approval, refund

from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from helpers import allow_refund

LOSING_REASONS = {"APPROVAL_CONSUMED", "STALE_EVIDENCE", "OBLIGATION_FAILED"}


def run_threads(db, clock, proposals: list[tuple[str, str]]):
    pipeline = Pipeline(db, clock=clock, busy_timeout_s=20.0)
    barrier = threading.Barrier(len(proposals))
    results: list = [None] * len(proposals)

    def work(i: int, proposal: str, actor: str) -> None:
        barrier.wait()
        results[i] = pipeline.submit(proposal, actor_id=actor, task_id=f"thread-{i}")

    threads = [threading.Thread(target=work, args=(i, p, a)) for i, (p, a) in
               enumerate(proposals)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    return results


def assert_one_winner(raw, verdicts: list[tuple[str, str]], n: int) -> None:
    counts = Counter(v for v, _ in verdicts)
    assert counts == {"ALLOW": 1, "BLOCK": n - 1}, verdicts
    assert {reason for v, reason in verdicts if v == "BLOCK"} <= LOSING_REASONS
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1
    assert raw.execute("SELECT count(*) FROM decisions").fetchone()[0] == n
    assert raw.execute("SELECT count(*) FROM pipeline_runs").fetchone()[0] == n


def test_double_spend_threads(db, clock, raw) -> None:
    n = 8
    results = run_threads(db, clock, [(refund(), F.AGENT)] * n)
    assert all(r.audit_status == "WRITTEN" for r in results)
    assert_one_winner(raw, [(str(r.final_verdict), r.reason_code) for r in results], n)
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone() == (500_000,)


def test_double_spend_processes(db, raw) -> None:
    n = 4
    ctx = multiprocessing.get_context("spawn")
    barrier, queue = ctx.Barrier(n), ctx.Queue()
    from workers import submit_worker

    procs = [ctx.Process(target=submit_worker, args=(str(db), barrier, queue, refund(), F.AGENT))
             for _ in range(n)]
    for p in procs:
        p.start()
    outcomes = [queue.get(timeout=120) for _ in range(n)]
    for p in procs:
        p.join(60)
        assert p.exitcode == 0
    assert all(status == "WRITTEN" for *_, status in outcomes)
    assert_one_winner(raw, [(v, reason) for v, reason, *_ in outcomes], n)


def test_two_approvals_over_the_remaining_balance(db, clock, raw) -> None:
    allow_refund(raw, raw, approval_id=add_approval(raw, max_amount=1_400_000),
                 order_id=F.ORDER_A, amount=1_400_000)  # 600,000 left
    results = run_threads(db, clock, [(refund(approval=F.APPROVAL_A), F.AGENT),
                                      (refund(approval=F.APPROVAL_A_BY_LEAD), F.AGENT)])
    verdicts = Counter(r.final_verdict for r in results)
    assert verdicts == {Verdict.ALLOW: 1, Verdict.BLOCK: 1}
    loser = next(r for r in results if r.final_verdict is Verdict.BLOCK)
    assert loser.reason_code in {"STALE_EVIDENCE", "OBLIGATION_FAILED"}
    if loser.reason_code == "OBLIGATION_FAILED":
        assert loser.agent_view().failed_check["obligation"] == "amount_within_remaining_balance"
    assert raw.execute("SELECT refunded_minor FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone() == (1_900_000,)
