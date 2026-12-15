"""replay <decision_id> reproduces stored decisions from the audit row alone."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from pipeline_support import add_approval, at_stage, refund

from anglers_guardrail.asec.contracts import ContractSet, load_contract_text, load_contracts
from anglers_guardrail.audit.replay import MISMATCH, NOT_REPLAYABLE, REPRODUCED, replay
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.risk.assessor import combine_policies, load_policy, parse_policy
from helpers import allow_refund


@pytest.mark.parametrize(("proposal", "actor"), [
    (refund(), F.AGENT),                                    # ALLOW
    (refund(amount=1_800_000), F.AGENT),                    # FAIL
    (refund(target=F.ORDER_B), F.AGENT),
    (refund(), F.READER),
    (refund(approval=F.APPROVAL_A_BY_LEAD), F.LEAD),
    (refund(approval=None), F.AGENT),                       # REQUEST_EVIDENCE
    ("{nope", F.AGENT),                                     # malformed
    (json.dumps({"op": "delete_order", "target_id": "ORD-1001", "params": {},
                 "evidence_refs": {}}), F.AGENT),           # unknown op
])
def test_replay_reproduces(pipeline, db, proposal, actor) -> None:
    r = pipeline.submit(proposal, actor_id=actor, task_id="t")
    report = replay(db, r.decision_id)
    assert report.status == REPRODUCED, report.checks
    assert report.exit_code == 0


def test_replay_after_the_database_moved_on(pipeline, db, raw, clock) -> None:
    r = pipeline.submit(refund(amount=100_000), actor_id=F.AGENT, task_id="t")
    assert r.final_verdict == "ALLOW"
    # Later: more refunds, and far later the approval would have expired anyway.
    allow_refund(raw, raw, approval_id=F.APPROVAL_A_BY_LEAD, order_id=F.ORDER_A, amount=1)
    clock.advance(30 * 24 * 3600)
    assert replay(db, r.decision_id).status == REPRODUCED


def test_replay_of_retry_budget_exhaustion(pipeline, db) -> None:
    for _ in range(2):
        pipeline.submit(refund(approval=None), actor_id=F.AGENT, task_id="t")
    r = pipeline.submit(refund(approval=None), actor_id=F.AGENT, task_id="t")
    assert r.reason_code == "RETRY_BUDGET_EXHAUSTED"
    assert replay(db, r.decision_id).status == REPRODUCED


def test_replay_of_stale_evidence(pipeline, db, raw, monkeypatch) -> None:
    at_stage(monkeypatch, "before_begin", lambda: allow_refund(
        raw, raw, approval_id=F.APPROVAL_A_BY_LEAD, order_id=F.ORDER_A, amount=1))
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    assert r.reason_code == "STALE_EVIDENCE"
    report = replay(db, r.decision_id)
    assert report.status == REPRODUCED
    assert ("final_reason_code", "STALE_EVIDENCE", "STALE_EVIDENCE", True) in report.checks


def test_replay_of_expiry_at_commit(pipeline, db, raw, clock, monkeypatch) -> None:
    approval = add_approval(raw, expires_in=timedelta(seconds=1))
    at_stage(monkeypatch, "before_begin", lambda: clock.advance(2))
    r = pipeline.submit(refund(approval=approval), actor_id=F.AGENT, task_id="t")
    assert r.reason_code == "EXPIRED_AT_COMMIT"
    report = replay(db, r.decision_id)
    assert report.status == REPRODUCED
    assert ("final_reason_code", "EXPIRED_AT_COMMIT", "EXPIRED_AT_COMMIT", True) in report.checks


def test_environmental_rollback_is_reported_as_such(pipeline, db, monkeypatch) -> None:
    def boom() -> None:
        raise RuntimeError("injected")

    at_stage(monkeypatch, "after_consume", boom)
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    report = replay(db, r.decision_id)
    assert report.status == REPRODUCED
    assert any("environmental" in n for n in report.notes)


def test_tampered_decision_is_a_mismatch(pipeline, db, raw) -> None:
    r = pipeline.submit(refund(amount=1_800_000), actor_id=F.AGENT, task_id="t")
    # Someone with direct file access drops the append-only trigger and edits the row.
    raw.execute("DROP TRIGGER decisions_no_update")
    stored = json.loads(raw.execute("SELECT obligations_json FROM decisions WHERE decision_id "
                                    "= ?", (r.decision_id,)).fetchone()[0])
    stored["verify"]["outcome"] = "PASS"
    raw.execute("UPDATE decisions SET obligations_json = ?, routed_verdict = 'ALLOW', "
                "final_verdict = 'BLOCK' WHERE decision_id = ?",
                (json.dumps(stored), r.decision_id))
    report = replay(db, r.decision_id)
    assert report.status == MISMATCH and report.exit_code == 1


def test_changed_contract_is_not_replayable(pipeline, db) -> None:
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    changed = load_contract_text(_refund_text() + "\n# edited\n", source="edited",
                                 file_operation="issue_refund")
    assert changed.contract_hash != load_contracts().get("issue_refund").contract_hash
    contracts = ContractSet({"issue_refund": changed}, {})
    report = replay(db, r.decision_id, contracts=contracts)
    assert report.status == NOT_REPLAYABLE and report.exit_code == 2
    assert "CONTRACT_CHANGED" in report.notes[0]


def test_changed_policy_is_not_replayable(pipeline, db) -> None:
    r = pipeline.submit(refund(), actor_id=F.AGENT, task_id="t")
    policy = parse_policy(b"""policy_version: 1
operations:
  issue_refund: {effect: write, impact: 1, reversibility: 1, sensitivity: 1, rationale: new}
""")
    assert replay(db, r.decision_id, policy=policy).status == NOT_REPLAYABLE


SECOND_PACK_POLICY = b"""policy_version: 1
operations:
  place_trade: {effect: write, impact: 2, reversibility: 1, sensitivity: 1, rationale: synthetic}
"""


@pytest.mark.parametrize("second_pack_first", [False, True])
@pytest.mark.parametrize("proposal", [refund(), refund(amount=1_800_000), refund(approval=None)])
def test_stored_decisions_still_replay_when_an_unrelated_pack_is_added(
        pipeline, db, proposal, second_pack_first) -> None:
    r = pipeline.submit(proposal, actor_id=F.AGENT, task_id="t")
    ours, theirs = load_policy(), parse_policy(SECOND_PACK_POLICY)
    both = combine_policies([theirs, ours] if second_pack_first else [ours, theirs])
    assert set(both.entries) > set(ours.entries)
    report = replay(db, r.decision_id, policy=both)
    assert report.status == REPRODUCED, report.checks


def test_each_operation_keeps_the_hash_of_its_own_packs_policy() -> None:
    ours, theirs = load_policy(), parse_policy(SECOND_PACK_POLICY)
    both = combine_policies([ours, theirs])
    assert {both.op_hashes[op] for op in ours.entries} == set(ours.op_hashes.values())
    assert both.op_hashes["place_trade"] == theirs.op_hashes["place_trade"]
    assert both.op_hashes["place_trade"] not in ours.op_hashes.values()
    changed = combine_policies([ours, parse_policy(SECOND_PACK_POLICY + b"# edited\n")])
    assert {changed.op_hashes[op] for op in ours.entries} == set(ours.op_hashes.values())
    assert changed.op_hashes["place_trade"] != both.op_hashes["place_trade"]


def test_unknown_decision_is_not_replayable(db) -> None:
    assert replay(db, "00000000-0000-4000-8000-000000000000").status == NOT_REPLAYABLE


def _refund_text() -> str:
    from importlib.resources import files

    contracts = files("anglers_guardrail.domains.ecommerce.contracts")
    return (contracts / "issue_refund.yaml").read_text("utf-8")
