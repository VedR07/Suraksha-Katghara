"""M7.5: a repeated request_id is answered from the audit trail and never executes twice.

Scope of a request is (actor_id, task_id, request_id). Covered here: identical repeats, the
rebuilt answer equalling the original for every kind of decision, conflicting repeats, a run
that never got a decision (in progress, then sealed), the seal fencing a still-alive original,
status queries, scoping, repeated reads, concurrent repeats, and the audit rows for all of it.
"""

from __future__ import annotations

import json
import multiprocessing
import threading

import pytest
from pipeline_support import at_stage, refund, state
from test_address import address
from workers import request_worker

from anglers_guardrail import idempotency as idem
from anglers_guardrail.asec.contracts import TrustRegistry
from anglers_guardrail.audit.replay import REPRODUCED, replay
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.result import PipelineResult
from helpers import insert_run, new_uuid

R1 = "1" * 32


def go(pipeline, proposal: str, request_id: str = R1, actor: str = F.AGENT, task: str = "t"):
    return pipeline.submit_request(proposal, request_id=request_id, actor_id=actor, task_id=task)


def view(result) -> dict:
    return result.agent_view().to_json() if isinstance(result, PipelineResult) \
        else result.response.to_json()


def events(raw) -> list[tuple]:
    return raw.execute("SELECT request_id, actor_id, task_id, original_decision_id, kind, result"
                       " FROM request_events ORDER BY rowid").fetchall()


def runs(raw) -> int:
    return raw.execute("SELECT count(*) FROM pipeline_runs").fetchone()[0]


def lookup() -> str:
    return json.dumps({"op": "lookup_order", "target_id": F.ORDER_A, "params": {},
                       "evidence_refs": {}})


# ── an identical repeat ─────────────────────────────────────────────────────────────────────


def test_a_repeat_of_an_executed_write_returns_the_stored_answer_and_does_nothing(
        pipeline, raw) -> None:
    first = go(pipeline, refund())
    assert first.final_verdict == "ALLOW"
    after_first = state(raw)
    again = go(pipeline, refund())
    assert isinstance(again, idem.StoredResult) and again.decision_id == first.decision_id
    assert view(again) == view(first)
    assert state(raw) == after_first  # no second refund, no second execution
    assert runs(raw) == 1  # the pipeline never ran again
    assert events(raw) == [(R1, F.AGENT, "t", first.decision_id, "DUPLICATE_RETURNED",
                            "ALL_OBLIGATIONS_PASSED")]


def test_every_repeat_is_recorded(pipeline, raw) -> None:
    first = go(pipeline, refund())
    for _ in range(3):
        go(pipeline, refund())
    assert [e[3:] for e in events(raw)] == [
        (first.decision_id, "DUPLICATE_RETURNED", "ALL_OBLIGATIONS_PASSED")] * 3


@pytest.mark.parametrize(("proposal", "actor"), [
    (refund(), F.AGENT),                                    # ALLOW, executed
    (refund(amount=1_800_000), F.AGENT),                    # OBLIGATION_FAILED, failed_check
    (refund(target=F.ORDER_B), F.AGENT),
    (refund(), F.READER),                                   # no permission
    (refund(approval=None), F.AGENT),                       # REQUEST_EVIDENCE, missing_refs
    ("{nope", F.AGENT),                                     # malformed
    (json.dumps({"op": "delete_order", "target_id": "ORD-1001", "params": {},
                 "evidence_refs": {}}), F.AGENT),           # unknown operation
    (address(), F.AGENT),                                   # ALLOW, a second kind of write
])
def test_the_rebuilt_answer_is_the_original_answer(pipeline, proposal, actor) -> None:
    first = go(pipeline, proposal, actor=actor)
    again = go(pipeline, proposal, actor=actor)
    assert isinstance(again, idem.StoredResult)
    assert view(again) == view(first)


# ── a different proposal under the same id ──────────────────────────────────────────────────


def test_another_proposal_under_a_used_id_is_a_conflict_and_executes_nothing(
        pipeline, raw) -> None:
    first = go(pipeline, refund(amount=100_000))
    before = state(raw)
    other = go(pipeline, refund(amount=200_000))
    assert isinstance(other, PipelineResult)
    assert (other.final_verdict, other.reason_code) == ("BLOCK", idem.IDEMPOTENCY_CONFLICT)
    assert other.decision_id != first.decision_id
    assert state(raw) == before
    (run, request_id) = raw.execute(
        "SELECT proposal_raw, request_id FROM pipeline_runs WHERE decision_id = ?",
        (other.decision_id,)).fetchone()
    assert request_id is None and json.loads(run)["params"]["amount_minor"] == 200_000
    reasons = json.loads(raw.execute("SELECT reasons_json FROM decisions WHERE decision_id = ?",
                                     (other.decision_id,)).fetchone()[0])
    assert reasons["request_id"] == R1 and reasons["conflicts_with"] == first.decision_id
    # the original still answers to its own proposal
    assert view(go(pipeline, refund(amount=100_000))) == view(first)


def test_a_proposal_that_differs_by_one_byte_is_a_conflict(pipeline) -> None:
    go(pipeline, refund())
    assert go(pipeline, refund() + " ").reason_code == idem.IDEMPOTENCY_CONFLICT


# ── scoping: (actor_id, task_id, request_id) ────────────────────────────────────────────────


def test_the_same_id_in_another_task_or_for_another_actor_is_another_request(
        pipeline, raw) -> None:
    mine = go(pipeline, refund())
    other_task = go(pipeline, refund(), task="t2")
    other_actor = go(pipeline, refund(), actor=F.LEAD)
    for result in (other_task, other_actor):
        assert isinstance(result, PipelineResult)
        assert result.decision_id != mine.decision_id
    assert runs(raw) == 3 and events(raw) == []


def test_another_actor_or_task_cannot_ask_about_a_request(pipeline) -> None:
    first = go(pipeline, refund())
    own = pipeline.request_status(request_id=R1, actor_id=F.AGENT, task_id="t")
    assert (own.state, own.response.decision_id) == (idem.DECIDED, first.decision_id)
    for actor, task in ((F.LEAD, "t"), (F.AGENT, "t2")):
        theirs = pipeline.request_status(request_id=R1, actor_id=actor, task_id=task)
        assert (theirs.state, theirs.response) == (idem.UNKNOWN, None)


@pytest.mark.parametrize("bad", ["", "r1", "A" * 32, "1" * 31, "1" * 33, None, 5])
def test_a_malformed_request_id_is_refused_before_anything_runs(pipeline, raw, bad) -> None:
    with pytest.raises(ValueError):
        go(pipeline, refund(), request_id=bad)
    with pytest.raises(ValueError):
        pipeline.request_status(request_id=bad, actor_id=F.AGENT, task_id="t")
    assert runs(raw) == 0


# ── a run with no decision: in progress, then sealed ────────────────────────────────────────


def stuck_run(raw, proposal: str = refund(), request_id: str = R1) -> str:
    """What a service killed before the commit leaves: a run row with a request_id, no decision."""
    decision_id = new_uuid()
    insert_run(raw, decision_id, request_id=request_id, actor_id=F.AGENT, task_id="t",
               digest=idem.request_digest(proposal))
    return decision_id


def test_a_young_unfinished_request_is_in_progress_and_nothing_is_started(
        pipeline, raw) -> None:
    original = stuck_run(raw)
    again = go(pipeline, refund())
    assert isinstance(again, idem.StoredResult) and again.in_progress
    assert again.decision_id == original
    assert runs(raw) == 1
    assert raw.execute("SELECT count(*) FROM decisions").fetchone()[0] == 0
    assert events(raw) == [(R1, F.AGENT, "t", original, "DUPLICATE_RETURNED",
                            idem.REQUEST_IN_PROGRESS)]
    status = pipeline.request_status(request_id=R1, actor_id=F.AGENT, task_id="t")
    assert (status.state, status.response) == (idem.IN_PROGRESS, None)


def test_an_old_unfinished_request_is_sealed_never_run(pipeline, raw, clock, db) -> None:
    original = stuck_run(raw)
    clock.advance(int(pipeline.request_min_age_s) + 1)
    before = state(raw)
    sealed = go(pipeline, refund())
    assert isinstance(sealed, idem.StoredResult) and sealed.decision_id == original
    assert (sealed.response.verdict, sealed.response.reason_code) == (
        "BLOCK", idem.REQUEST_ABANDONED)
    assert state(raw) == before and runs(raw) == 1  # nothing executed, no new run
    # the seal is the original's own decision, and it stays: asking again gives the same answer
    assert view(go(pipeline, refund())) == view(sealed)
    assert [e[4:] for e in events(raw)] == [("DUPLICATE_RETURNED", idem.REQUEST_ABANDONED)] * 2
    assert replay(db, original).status == REPRODUCED


def test_sealing_waits_for_the_minimum_age(pipeline, raw, clock) -> None:
    stuck_run(raw)
    clock.advance(int(pipeline.request_min_age_s) - 1)
    assert go(pipeline, refund()).in_progress
    assert raw.execute("SELECT count(*) FROM decisions").fetchone()[0] == 0


def test_a_sealed_original_can_never_commit(pipeline, raw, clock, monkeypatch) -> None:
    """The original is still alive (paused before its transaction) when a repeat seals it. Its
    commit must then fail and roll back: the decision row is the fence."""
    sealed: list = []
    before = state(raw)

    def seal_it() -> None:
        clock.advance(int(pipeline.request_min_age_s) + 1)
        sealed.append(go(pipeline, refund()))

    at_stage(monkeypatch, "before_begin", seal_it)
    original = go(pipeline, refund())
    assert sealed and sealed[0].response.reason_code == idem.REQUEST_ABANDONED
    assert original.final_verdict == "BLOCK"
    assert state(raw) == before  # nothing was left behind by the original
    assert raw.execute("SELECT final_verdict, reason_code FROM decisions").fetchall() == [
        ("BLOCK", idem.REQUEST_ABANDONED)]
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 0


# ── status queries ──────────────────────────────────────────────────────────────────────────


def test_a_status_query_reports_the_state_and_is_recorded(pipeline, raw) -> None:
    def ask():
        return pipeline.request_status(request_id=R1, actor_id=F.AGENT, task_id="t")

    assert ask().state == idem.UNKNOWN
    first = go(pipeline, refund())
    done = ask()
    assert done.state == idem.DECIDED and done.response.to_json() == view(first)
    assert events(raw) == [(R1, F.AGENT, "t", None, "STATUS_QUERY", "UNKNOWN"),
                           (R1, F.AGENT, "t", first.decision_id, "STATUS_QUERY", "DECIDED")]


# ── reads ───────────────────────────────────────────────────────────────────────────────────


def test_a_repeated_allowed_read_runs_again_as_a_new_audited_run(pipeline, raw) -> None:
    first = go(pipeline, lookup())
    again = go(pipeline, lookup())
    assert isinstance(first, PipelineResult) and isinstance(again, PipelineResult)
    assert first.decision_id != again.decision_id and again.final_verdict == "ALLOW"
    assert runs(raw) == 2 and events(raw) == []
    assert raw.execute("SELECT count(*) FROM pipeline_runs WHERE request_id IS NOT NULL"
                       ).fetchone()[0] == 1
    status = pipeline.request_status(request_id=R1, actor_id=F.AGENT, task_id="t")
    assert (status.state, status.response) == (idem.DECIDED, None)  # a read's answer is not kept


# ── concurrent repeats ──────────────────────────────────────────────────────────────────────


def test_concurrent_repeats_execute_once(db, raw, clock) -> None:
    pipelines = [Pipeline(db, clock=clock, busy_timeout_s=10.0, audit_backoff_s=0.01)
                 for _ in range(8)]
    barrier, out = threading.Barrier(len(pipelines)), []

    def worker(p: Pipeline) -> None:
        barrier.wait()
        out.append(go(p, refund()))

    threads = [threading.Thread(target=worker, args=(p,)) for p in pipelines]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert len(out) == len(pipelines)
    owners = [r for r in out if isinstance(r, PipelineResult)]
    assert len(owners) == 1 and owners[0].final_verdict == "ALLOW"
    assert {r.decision_id for r in out} == {owners[0].decision_id}
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1
    assert runs(raw) == 1


def test_concurrent_repeats_from_separate_processes_execute_once(db, raw) -> None:
    n = 4
    ctx = multiprocessing.get_context("spawn")
    barrier, queue = ctx.Barrier(n), ctx.Queue()
    procs = [ctx.Process(target=request_worker,
                         args=(str(db), barrier, queue, refund(), R1, F.AGENT))
             for _ in range(n)]
    for p in procs:
        p.start()
    results = [queue.get(timeout=120) for _ in procs]
    for p in procs:
        p.join(60)
    owners = [r for r in results if r[0] == "RUN"]
    assert len(owners) == 1 and owners[0][1] == "ALLOW"
    assert {r[2] for r in results} == {owners[0][2]}
    assert raw.execute("SELECT count(*) FROM refunds").fetchone()[0] == 1
    assert runs(raw) == 1


# ── the audit trail of repeats ──────────────────────────────────────────────────────────────


def test_replay_reproduces_a_conflict(pipeline, db) -> None:
    go(pipeline, refund(amount=100_000))
    conflict = go(pipeline, refund(amount=200_000))
    report = replay(db, conflict.decision_id)
    assert report.status == REPRODUCED, report.checks


def test_a_stored_answer_is_never_evidence() -> None:
    trust = TrustRegistry.from_access_policy()
    assert "request_events" in trust.audit
    assert not ({"request_events", "pipeline_runs", "decisions"} & trust.evidence)
