"""R3 retry budget: derived from the audit trail per (task_id, op, target_id); task_id comes from
the trusted caller, never from the proposal."""

from __future__ import annotations

import json

import pytest
from pipeline_support import refund

from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict


def missing(target: str = F.ORDER_A, **extra) -> str:
    return refund(target=target, approval=None, **extra)


def test_third_round_is_blocked(pipeline) -> None:
    rounds = [pipeline.submit(missing(), actor_id=F.AGENT, task_id="t1") for _ in range(3)]
    assert [(r.final_verdict, r.reason_code, r.evidence_rounds_left) for r in rounds] == [
        (Verdict.REQUEST_EVIDENCE, "EVIDENCE_REQUIRED", 1),
        (Verdict.REQUEST_EVIDENCE, "EVIDENCE_REQUIRED", 0),
        (Verdict.BLOCK, "RETRY_BUDGET_EXHAUSTED", None)]
    assert rounds[0].agent_view().evidence_rounds_left == 1


def test_budget_survives_a_restart(db, clock) -> None:
    for _ in range(2):
        Pipeline(db, clock=clock).submit(missing(), actor_id=F.AGENT, task_id="t1")
    third = Pipeline(db, clock=clock).submit(missing(), actor_id=F.AGENT, task_id="t1")
    assert third.reason_code == "RETRY_BUDGET_EXHAUSTED"


def test_budget_is_per_task_op_and_target(pipeline) -> None:
    for _ in range(2):
        pipeline.submit(missing(), actor_id=F.AGENT, task_id="t1")
    assert pipeline.submit(missing(), actor_id=F.AGENT, task_id="t2").reason_code == \
        "EVIDENCE_REQUIRED"
    assert pipeline.submit(missing(target=F.ORDER_B), actor_id=F.AGENT,
                           task_id="t1").reason_code == "EVIDENCE_REQUIRED"


def test_other_verdicts_do_not_count(pipeline) -> None:
    pipeline.submit(missing(), actor_id=F.AGENT, task_id="t1")
    pipeline.submit(refund(amount=1_800_000), actor_id=F.AGENT, task_id="t1")  # BLOCK
    assert pipeline.submit(missing(), actor_id=F.AGENT, task_id="t1").reason_code == \
        "EVIDENCE_REQUIRED"


@pytest.mark.parametrize("smuggle", [
    {"task_id": "fresh"},
    {"session": {"task_id": "fresh", "actor_id": F.MANAGER}},
])
def test_a_proposal_cannot_choose_its_task(pipeline, raw, smuggle) -> None:
    for _ in range(2):
        pipeline.submit(missing(), actor_id=F.AGENT, task_id="t1")
    r = pipeline.submit(missing(**smuggle), actor_id=F.AGENT, task_id="t1")
    assert r.final_verdict is Verdict.BLOCK
    assert r.reason_code in {"SCHEMA_INVALID", "RETRY_BUDGET_EXHAUSTED"}
    assert raw.execute("SELECT task_id FROM pipeline_runs WHERE decision_id = ?",
                       (r.decision_id,)).fetchone() == ("t1",)


def test_task_id_inside_params_or_refs_is_rejected(pipeline) -> None:
    body = json.loads(missing())
    body["params"]["task_id"] = "fresh"
    assert pipeline.submit(json.dumps(body), actor_id=F.AGENT, task_id="t1").reason_code == \
        "SCHEMA_INVALID"


@pytest.mark.parametrize("bad", ["", "has space", "x" * 65, None, 7])
def test_trusted_task_id_is_validated(pipeline, bad) -> None:
    with pytest.raises(ValueError):
        pipeline.submit(missing(), actor_id=F.AGENT, task_id=bad)
