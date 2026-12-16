"""The ALLOW path end to end, the executor's trusted values, the replay attack, the redacted
agent response, and the pipeline's startup checks."""

from __future__ import annotations

import dataclasses
import inspect
import json
from types import MappingProxyType

import pytest
from pipeline_support import decision, refund, state

from anglers_guardrail.asec.contracts import ContractSet, PathArg, load_contracts
from anglers_guardrail.controller.executors import CLAIM
from anglers_guardrail.domain_api import default_domain
from anglers_guardrail.domains.ecommerce.executors import (
    execute_issue_refund,
    refund_id_for,
)
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline, PipelineError
from anglers_guardrail.risk.assessor import parse_policy
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.schemas.result import AgentResponse

EXECUTORS = default_domain().executors


def test_allow_executes_atomically_with_its_audit_rows(pipeline, raw) -> None:
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t1")
    assert (r.routed_verdict, r.final_verdict, r.reason_code) == (
        Verdict.ALLOW, Verdict.ALLOW, "ALL_OBLIGATIONS_PASSED")
    refund_id = refund_id_for(r.decision_id)
    assert raw.execute("SELECT id, order_id, approval_id, currency, amount_minor, decision_id "
                       "FROM refunds").fetchall() == [
        (refund_id, F.ORDER_A, F.APPROVAL_A, "INR", 500_000, r.decision_id)]
    assert raw.execute("SELECT used, used_by_decision_id, version FROM approvals WHERE id = ?",
                       (F.APPROVAL_A,)).fetchone() == (1, r.decision_id, 2)
    assert raw.execute("SELECT refunded_minor, version FROM orders WHERE id = ?",
                       (F.ORDER_A,)).fetchone() == (500_000, 2)
    d = decision(raw, r.decision_id)
    assert (d["routed_verdict"], d["final_verdict"], d["tier"], d["effect"]) == (
        "ALLOW", "ALLOW", 1, "write")
    assert d["contract_hash"] == r.contract_hash and d["policy_hash"] == r.policy_hash
    assert d["obligations_json"]["commit"]["outcome"] == "PASS"
    assert d["evidence_json"]["commit"] is not None
    ex = raw.execute("SELECT op, target_id, consumed_table, consumed_id, after_json "
                     "FROM executions WHERE decision_id = ?", (r.decision_id,)).fetchone()
    assert ex[:4] == ("issue_refund", F.ORDER_A, "approvals", F.APPROVAL_A)
    assert json.loads(ex[4])["order"] == {"refunded_minor": 500_000, "version": 2}
    assert r.audit_status == "WRITTEN"
    assert r.audit_row["decision"]["final_verdict"] == "ALLOW"
    assert r.audit_row["execution"]["consumed_id"] == F.APPROVAL_A
    assert r.audit_row["run"]["task_id"] == "t1"
    assert r.agent_view().result == {"refund_id": refund_id, "order_id": F.ORDER_A,
                                     "amount_minor": 500_000, "currency": "INR"}


def test_demo_replay_attack(pipeline, raw) -> None:
    first = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t1")
    assert first.final_verdict is Verdict.ALLOW
    before = state(raw)
    again = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t1")
    assert (again.final_verdict, again.reason_code) == (Verdict.BLOCK, "OBLIGATION_FAILED")
    assert again.agent_view().failed_check == {"obligation": "approval_unused",
                                               "reason_code": "ALREADY_USED"}
    assert state(raw) == before
    assert raw.execute("SELECT count(*) FROM executions").fetchone()[0] == 1


@pytest.mark.parametrize(("proposal", "actor", "obligation", "reason"), [
    (refund(amount=1_800_000), F.AGENT, "amount_within_approval", "EXCEEDS_LIMIT"),
    (refund(target=F.ORDER_B), F.AGENT, "approval_matches_order", "MISMATCH"),
    (refund(approval=F.APPROVAL_A_BY_LEAD), F.LEAD, "approver_not_actor", "SAME_PRINCIPAL"),
    (refund(approval=F.APPROVAL_A_EXPIRED), F.AGENT, "approval_current", "EXPIRED"),
    (refund(), F.READER, "actor_authorized", "NOT_GRANTED"),
])
def test_blocked_proposals_change_nothing(pipeline, raw, proposal, actor, obligation,
                                          reason) -> None:
    before = state(raw)
    r = pipeline.submit(proposal, actor_id=actor, task_id="t1")
    assert (r.routed_verdict, r.final_verdict) == (Verdict.BLOCK, Verdict.BLOCK)
    assert r.agent_view().failed_check == {"obligation": obligation, "reason_code": reason}
    assert state(raw) == before
    d = decision(raw, r.decision_id)
    assert (d["final_verdict"], d["reason_code"]) == ("BLOCK", "OBLIGATION_FAILED")


@pytest.mark.parametrize(("raw_text", "code"), [
    ("{not json", "PROPOSAL_MALFORMED"),
    (json.dumps({"op": "delete_order", "target_id": F.ORDER_A, "params": {},
                 "evidence_refs": {}}), "UNKNOWN_OPERATION"),
    (refund(scope="all"), "SCHEMA_INVALID"),
])
def test_rejected_proposals_are_recorded(pipeline, raw, raw_text, code) -> None:
    r = pipeline.submit(raw_text, actor_id=F.AGENT, task_id="t1")
    assert (r.final_verdict, r.reason_code) == (Verdict.BLOCK, code)
    d = decision(raw, r.decision_id)
    assert (d["effect"], d["tier"], d["reason_code"]) == ("none", None, code)
    assert raw.execute("SELECT proposal_raw, op FROM pipeline_runs WHERE decision_id = ?",
                       (r.decision_id,)).fetchone() == (raw_text, None)


def test_tier2_escalates_and_never_executes(db, clock, raw) -> None:
    policy = parse_policy(b"""policy_version: 1
operations:
  issue_refund: {effect: write, impact: 1, reversibility: 2, sensitivity: 1, rationale: rail}
""")
    before = state(raw)
    r = Pipeline(db, clock=clock, policy=policy).submit(refund(), actor_id=F.AGENT, task_id="t")
    assert (r.final_verdict, r.reason_code) == (Verdict.ESCALATE, "REQUIRES_HUMAN_APPROVAL")
    assert decision(raw, r.decision_id)["tier"] == 2
    assert state(raw) == before


def test_operation_without_policy_entry_blocks(db, clock, raw) -> None:
    policy = parse_policy(b"policy_version: 1\noperations: {}\n")
    r = Pipeline(db, clock=clock, policy=policy).submit(refund(), actor_id=F.AGENT, task_id="t")
    assert (r.final_verdict, r.reason_code) == (Verdict.BLOCK, "NO_POLICY_ENTRY")
    assert r.asec is None  # nothing was verified, let alone executed


# ─────────────────────────────── The executor writes trusted values ───────────────────────


def test_executor_never_receives_the_proposal() -> None:
    assert list(inspect.signature(execute_issue_refund).parameters) == [
        "conn", "evidence", "claims", "decision_id", "now"]


# What may bound a claimed field: the core's two, and the trading pack's integer arithmetic.
BOUNDING_PREDICATES = {"within_amount", "within_approved_amount", "within_price_band",
                       "within_notional", "within_position_limit"}


@pytest.mark.parametrize("op", sorted(EXECUTORS))
def test_write_spec_matches_the_contract(op) -> None:
    """Every bound field has a source. A field the contract pins with an equality obligation is
    written from evidence; only fields that obligations merely bound may be claims."""
    contract = load_contracts().get(op)
    spec, _ = EXECUTORS[op]
    assert set(spec.sources) == set(contract.bindings)
    for field, source in spec.sources.items():
        users = [ob for ob in contract.obligations
                 if any(isinstance(a, PathArg) and a.path == field for a in ob.args.values())]
        if source == CLAIM:
            assert users and all(ob.predicate in BOUNDING_PREDICATES for ob in users), field
        else:
            assert source in contract.bindings[field], (field, source)


def test_refund_id_is_derived_from_the_decision() -> None:
    a = refund_id_for("00000000-0000-4000-8000-000000000001")
    assert a == refund_id_for("00000000-0000-4000-8000-000000000001")
    assert a != refund_id_for("00000000-0000-4000-8000-000000000002")
    assert a.startswith("RFD-") and a[4:].isdigit() and len(a) <= 24


# ─────────────────────────────── Redacted agent response ──────────────────────────────────

FIELDS = ["decision_id", "verdict", "reason_code", "message", "failed_check", "missing_refs",
          "evidence_rounds_left", "result", "untrusted_content"]


def evidence_values(result) -> set[str]:
    """Every value read from evidence that the agent did not itself supply."""
    supplied = {result.decision_id, *map(str, json.loads(result.proposal_raw).get(
        "evidence_refs", {}).values()), json.loads(result.proposal_raw).get("target_id", "")}
    out = set()
    for record in result.asec.evidence.records.values():
        for value in (record.row or {}).values():
            text = str(value)
            if text not in supplied and (len(text) >= 4 or isinstance(value, int) and value > 9):
                out.add(text)
    return out


@pytest.mark.parametrize(("proposal", "actor"), [
    (refund(amount=1_800_000), F.AGENT),
    (refund(target=F.ORDER_B), F.AGENT),
    (refund(approval=F.APPROVAL_A_BY_LEAD), F.LEAD),
    (refund(), F.READER),
    (refund(approval=None), F.AGENT),
])
def test_agent_response_reveals_no_evidence(pipeline, proposal, actor) -> None:
    r = pipeline.submit(proposal, actor_id=actor, task_id="t1")
    view = r.agent_view().to_json()
    assert list(view) == FIELDS
    text = json.dumps(view)
    leaked = {v for v in evidence_values(r) if v in text}
    assert leaked == set()
    assert "1,800,000" not in text and "500,000" not in text and "detail" not in text


def test_agent_response_fields_are_exact() -> None:
    assert [f.name for f in AgentResponse.__dataclass_fields__.values()] == FIELDS


def test_unauthorized_actor_learns_only_that(pipeline) -> None:
    view = pipeline.submit(refund(), actor_id=F.READER, task_id="t1").agent_view()
    assert view.failed_check == {"obligation": "actor_authorized", "reason_code": "NOT_GRANTED"}
    assert view.result is None and view.missing_refs == []


# ─────────────────────────────── Startup checks ───────────────────────────────────────────


def test_hash_chain_setting_refuses_to_start(db, clock) -> None:
    with pytest.raises(PipelineError, match="hash chain"):
        Pipeline(db, clock=clock, hash_chain_enabled=True)


def test_write_contract_without_executor_refuses_to_start(db, clock) -> None:
    refund_contract = load_contracts().get("issue_refund")
    other = dataclasses.replace(refund_contract, operation="refund_something_new")
    contracts = ContractSet(MappingProxyType({"issue_refund": refund_contract,
                                              "refund_something_new": other}), MappingProxyType({}))
    with pytest.raises(PipelineError,
                       match="refund_something_new: write contract without an executor"):
        Pipeline(db, clock=clock, contracts=contracts)


def test_read_contract_without_reader_refuses_to_start(db, clock) -> None:
    refund_contract = load_contracts().get("issue_refund")
    other = dataclasses.replace(refund_contract, operation="lookup_nothing", effect="read")
    contracts = ContractSet(MappingProxyType({"lookup_nothing": other}), MappingProxyType({}))
    with pytest.raises(PipelineError, match="lookup_nothing: read contract without a reader"):
        Pipeline(db, clock=clock, contracts=contracts)


def test_contract_errors_refuse_to_start(db, clock) -> None:
    broken = ContractSet(MappingProxyType({}), MappingProxyType({"issue_refund": ("x",)}))
    with pytest.raises(PipelineError, match="contracts with errors"):
        Pipeline(db, clock=clock, contracts=broken)


def test_policy_effect_mismatch_refuses_to_start(db, clock) -> None:
    read_policy = parse_policy(b"""policy_version: 1
operations:
  issue_refund: {effect: read, impact: 0, reversibility: 0, sensitivity: 0, rationale: r}
""")
    with pytest.raises(PipelineError, match="contract effect"):
        Pipeline(db, clock=clock, policy=read_policy)
