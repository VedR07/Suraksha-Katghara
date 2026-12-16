"""Task scope (core rules v2): a write runs only inside the scope its task was declared with.

These tests declare their own scopes (`real_scope`): no broad test scope is added.
"""

from __future__ import annotations

import dataclasses
import json
from importlib.resources import files

import pytest
from pipeline_support import decision, refund, state

from anglers_guardrail import pipeline as pipeline_module
from anglers_guardrail.asec.contracts import (
    SCOPE_EVIDENCE,
    SCOPE_OBLIGATIONS,
    SCOPE_OBLIGATIONS_V2,
    check_contract,
    contract_hash,
    load_contracts,
)
from anglers_guardrail.audit.replay import MISMATCH, NOT_REPLAYABLE, REPRODUCED, replay
from anglers_guardrail.core_rules import CURRENT_CORE_RULES_VERSION
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.pipeline import Pipeline
from anglers_guardrail.schemas.decisions import Verdict
from anglers_guardrail.task_scope import declare_scope

pytestmark = pytest.mark.real_scope

REFUND_SCOPE = {"writes": [{"op": "issue_refund", "targets": [F.ORDER_A],
                            "limits": {"amount_minor": {"max": 500_000}}}]}
ADDRESS = json.dumps({
    "op": "update_customer_address", "target_id": F.CUSTOMER_A,
    "params": {"addr_line1": "88, Lake View Road", "addr_line2": "Tower B, Flat 1203",
               "city": "Bengaluru", "region": "Karnataka", "postal_code": "560034",
               "country": "IN"},  # what CRQ-7001 asks for
    "evidence_refs": {"change_request_id": F.CRQ_A_VERIFIED}})


def go(pipeline, raw_proposal, task="t1"):
    return pipeline.submit(raw_proposal, actor_id=F.AGENT, task_id=task)


def blocked_by(result, obligation: str, reason: str | None = None) -> None:
    assert result.final_verdict is Verdict.BLOCK, result.reason_code
    assert result.reason_code == "OBLIGATION_FAILED"
    assert result.reasons["obligation"] == obligation
    if reason is not None:
        assert result.reasons["reason_code"] == reason


def _file(op: str) -> str:
    pack = ("trading" if op in ("submit_order", "cancel_order")
            else "reversals" if op.startswith("rev") else "ecommerce")
    return files(f"anglers_guardrail.domains.{pack}.contracts").joinpath(
        f"{op}.yaml").read_text("utf-8")


# ── the rules are in every write contract ───────────────────────────────────────────────────

def test_every_write_contract_carries_the_scope_obligations() -> None:
    writes = [c for c in load_contracts().contracts.values() if c.effect == "write"]
    assert {c.operation for c in writes} == {
        "issue_refund", "update_customer_address", "reverse_refund", "revert_customer_address",
        "submit_order", "cancel_order"}
    for contract in writes:
        names = [o.name for o in contract.obligations]
        at = names.index(SCOPE_OBLIGATIONS[0])
        assert tuple(names[at:at + 5]) == SCOPE_OBLIGATIONS
        assert at > 0 and all(  # only the actor's own checks come before them
            o.evidence <= {"actor"} for o in contract.obligations[:at])
        entry = contract.evidence[SCOPE_EVIDENCE]
        assert (entry.table, entry.key) == ("task_scopes", "session.task_id")
        # The file, and so its hash, are untouched: old decisions still name the same hash.
        assert contract.contract_hash == contract_hash(_file(contract.operation))


def test_rules_version_2_is_frozen_at_four_obligations() -> None:
    """Version 2 is what the first M7.7 decisions were judged by. It never gains the pin check."""
    for c in load_contracts(core_rules_version=2).contracts.values():
        if c.effect != "write":
            continue
        names = [o.name for o in c.obligations]
        at = names.index(SCOPE_OBLIGATIONS[0])
        assert tuple(names[at:at + 4]) == SCOPE_OBLIGATIONS_V2
        assert SCOPE_OBLIGATIONS[4] not in names


def test_read_contracts_get_no_scope_obligations() -> None:
    for c in load_contracts().contracts.values():
        if c.effect == "read":
            assert SCOPE_EVIDENCE not in c.evidence
            assert not set(SCOPE_OBLIGATIONS) & {o.name for o in c.obligations}


def test_rules_version_1_adds_nothing() -> None:
    for c in load_contracts(core_rules_version=1).contracts.values():
        assert SCOPE_EVIDENCE not in c.evidence
        assert not set(SCOPE_OBLIGATIONS) & {o.name for o in c.obligations}


def test_a_contract_file_cannot_use_the_scope_machinery() -> None:
    text = _file("issue_refund")
    attempts = {
        "CORE_ONLY_PREDICATE": text.replace(
            "  - name: actor_exists", "  - name: sneaky\n    predicate: within_task_scope\n"
            "    args: {check: {const: limit}}\n  - name: actor_exists"),
        "BAD_KEY_SOURCE": text.replace("  approver: ", "  scope:    {table: task_scopes,"
                                       " key: session.task_id}\n  approver: "),
    }
    for code, bad in attempts.items():
        result = check_contract(bad, source="issue_refund.yaml", file_operation="issue_refund")
        assert result.contract is None
        assert code in {i.code for i in result.errors}, (code, result.errors)


def test_a_contract_that_already_uses_a_reserved_name_is_refused() -> None:
    text = _file("issue_refund").replace("name: actor_exists", f"name: {SCOPE_OBLIGATIONS[1]}")
    result = check_contract(text, source="issue_refund.yaml", file_operation="issue_refund")
    assert result.contract is None  # refused, never silently merged


# ── enforcement through the pipeline ────────────────────────────────────────────────────────

def test_an_in_scope_refund_is_allowed(db, clock, raw) -> None:
    declare_scope(db, "t1", REFUND_SCOPE, opened_by="op", clock=clock)
    r = go(Pipeline(db, clock=clock), refund())
    assert r.final_verdict is Verdict.ALLOW and r.audit_status == "WRITTEN"
    assert decision(raw, r.decision_id)["core_rules_version"] == CURRENT_CORE_RULES_VERSION
    outcomes = {o.name: str(o.outcome) for o in r.asec.engine.obligations}
    assert all(outcomes[n] == "PASS" for n in SCOPE_OBLIGATIONS)


def test_a_task_with_no_scope_can_write_nothing(db, clock, raw) -> None:
    before = state(raw)
    r = go(Pipeline(db, clock=clock), refund(), task="never-declared")
    blocked_by(r, "task_scope_present", "NOT_FOUND")
    assert state(raw) == before


def test_an_operation_outside_the_scope_is_blocked(db, clock, raw) -> None:
    declare_scope(db, "t1", {"writes": [{"op": "update_customer_address",
                                         "targets": [F.CUSTOMER_A]}]}, opened_by="op", clock=clock)
    before = state(raw)
    r = go(Pipeline(db, clock=clock), refund())
    blocked_by(r, "task_scope_operation", "OPERATION_NOT_IN_SCOPE")
    assert state(raw) == before


def test_a_target_outside_the_scope_is_blocked(db, clock, raw) -> None:
    declare_scope(db, "t1", {"writes": [{"op": "issue_refund", "targets": [F.ORDER_B]}]},
                  opened_by="op", clock=clock)
    before = state(raw)
    r = go(Pipeline(db, clock=clock), refund(F.ORDER_A))
    blocked_by(r, "task_scope_target", "TARGET_NOT_IN_SCOPE")
    assert state(raw) == before


@pytest.mark.parametrize(("limit", "amount", "allowed"), [
    ({"max": 100_000}, 100_000, True), ({"max": 100_000}, 100_001, False),
    ({"exact": 100_000}, 100_000, True), ({"exact": 100_000}, 99_999, False),
    ({"exact": 100_000}, 100_001, False),
])
def test_limits_bound_the_amount_even_when_an_approval_would_allow_more(
        db, clock, raw, limit, amount, allowed) -> None:
    declare_scope(db, "t1", {"writes": [{"op": "issue_refund", "targets": [F.ORDER_A],
                                         "limits": {"amount_minor": limit}}]},
                  opened_by="op", clock=clock)  # APR-5001 would allow up to 500,000
    before = state(raw)
    r = go(Pipeline(db, clock=clock), refund(amount=amount))
    if allowed:
        assert r.final_verdict is Verdict.ALLOW
    else:
        blocked_by(r, "task_scope_limit", "OUTSIDE_LIMIT")
        assert state(raw) == before


def test_a_scope_failure_is_a_block_even_when_evidence_is_missing(db, clock) -> None:
    """Out of scope is never answered with REQUEST_EVIDENCE, which would invite a retry."""
    declare_scope(db, "t1", {"writes": [{"op": "issue_refund", "targets": [F.ORDER_B]}]},
                  opened_by="op", clock=clock)
    r = go(Pipeline(db, clock=clock), refund(F.ORDER_A, approval=None))
    blocked_by(r, "task_scope_target")
    assert r.final_verdict is not Verdict.REQUEST_EVIDENCE


def test_a_scope_is_per_task(db, clock) -> None:
    declare_scope(db, "t1", REFUND_SCOPE, opened_by="op", clock=clock)
    p = Pipeline(db, clock=clock)
    blocked_by(go(p, refund(), task="t2"), "task_scope_present")  # t2 has no scope
    assert go(p, refund(), task="t1").final_verdict is Verdict.ALLOW


def test_an_address_change_is_scoped_like_any_write(db, clock) -> None:
    declare_scope(db, "t1", REFUND_SCOPE, opened_by="op", clock=clock)
    blocked_by(go(Pipeline(db, clock=clock), ADDRESS), "task_scope_operation")
    declare_scope(db, "t2", {"writes": [{"op": "update_customer_address",
                                         "targets": [F.CUSTOMER_A]}]}, opened_by="op", clock=clock)
    assert go(Pipeline(db, clock=clock), ADDRESS, task="t2").final_verdict is Verdict.ALLOW


def test_reads_need_no_scope(db, clock) -> None:
    read = json.dumps({"op": "lookup_order", "target_id": F.ORDER_A, "params": {},
                       "evidence_refs": {}})
    assert go(Pipeline(db, clock=clock), read, task="no-scope-at-all").final_verdict is \
        Verdict.ALLOW


def test_a_scope_row_that_does_not_match_its_hash_is_not_trusted(db, clock, raw) -> None:
    """The triggers refuse an UPDATE, so a forged row can only arrive as a new row; the engine
    still refuses one whose text does not match its hash."""
    raw.execute("INSERT INTO task_scopes (id, scope_json, scope_sha256, opened_by, opened_at) "
                "VALUES ('forged', ?, ?, 'x', '2026-06-01T12:00:00Z')",
                (json.dumps({"version": 1, "writes": [{"op": "issue_refund", "targets": [
                    F.ORDER_A], "limits": {}, "max_count": 1}], "read_subjects": None}),
                 "0" * 64))
    r = go(Pipeline(db, clock=clock), refund(), task="forged")
    assert r.final_verdict is Verdict.BLOCK and r.reason_code == "OBLIGATION_UNDECIDABLE"


def test_a_repeat_of_a_blocked_request_returns_the_stored_answer(db, clock, raw) -> None:
    declare_scope(db, "t1", {"writes": [{"op": "issue_refund", "targets": [F.ORDER_B]}]},
                  opened_by="op", clock=clock)
    p = Pipeline(db, clock=clock)
    rid = "a" * 32
    first = p.submit_request(refund(), request_id=rid, actor_id=F.AGENT, task_id="t1")
    again = p.submit_request(refund(), request_id=rid, actor_id=F.AGENT, task_id="t1")
    assert first.final_verdict is Verdict.BLOCK
    assert again.decision_id == first.decision_id
    assert raw.execute("SELECT count(*) FROM pipeline_runs").fetchone()[0] == 1


# ── replay applies the rules the decision was made under ────────────────────────────────────

def test_a_version_2_decision_replays_with_the_scope_obligations(db, clock) -> None:
    declare_scope(db, "t1", REFUND_SCOPE, opened_by="op", clock=clock)
    p = Pipeline(db, clock=clock)
    allowed = go(p, refund())
    declare_scope(db, "t2", {"writes": [{"op": "issue_refund", "targets": [F.ORDER_B]}]},
                  opened_by="op", clock=clock)
    blocked = go(p, refund(), task="t2")
    for r in (allowed, blocked):
        report = replay(db, r.decision_id)
        assert report.status == REPRODUCED, report.checks
    names = [o["name"] for o in
             blocked.audit_row["decision"]["obligations_json"]["verify"]["obligations"]]
    assert set(SCOPE_OBLIGATIONS) <= set(names)


def _recorded_as_version(monkeypatch, version: int) -> None:
    original = pipeline_module._decision_row
    monkeypatch.setattr(pipeline_module, "_decision_row",
                        lambda *a, **k: dataclasses.replace(original(*a, **k),
                                                            core_rules_version=version))


def test_a_version_1_decision_replays_without_a_scope_obligation(db, clock, raw,
                                                                 monkeypatch) -> None:
    """What every decision made before M7.7 looks like: judged by the file's obligations only,
    recorded as version 1, with no scope in its evidence."""
    _recorded_as_version(monkeypatch, 1)
    # The live pipeline has no legacy path of its own; the test hands it version-1 contracts.
    p = Pipeline(db, clock=clock, contracts=load_contracts(core_rules_version=1))
    old = go(p, refund(), task="made-before-scopes")
    assert old.final_verdict is Verdict.ALLOW
    assert decision(raw, old.decision_id)["core_rules_version"] == 1
    names = [o["name"] for o in
             old.audit_row["decision"]["obligations_json"]["verify"]["obligations"]]
    assert not set(SCOPE_OBLIGATIONS) & set(names)
    assert replay(db, old.decision_id).status == REPRODUCED


def test_the_stored_version_decides_how_a_decision_replays(db, clock, monkeypatch) -> None:
    """The same stored obligations do not replay under the other version's rules."""
    _recorded_as_version(monkeypatch, 1)
    p = Pipeline(db, clock=clock, contracts=load_contracts(core_rules_version=1))
    old = go(p, refund(), task="made-before-scopes")
    wrong = load_contracts(core_rules_version=CURRENT_CORE_RULES_VERSION)  # ignored the stored one
    assert replay(db, old.decision_id, contracts=wrong).status == MISMATCH


def test_a_decision_with_an_unknown_rules_version_is_not_replayable(db, clock, monkeypatch) -> None:
    _recorded_as_version(monkeypatch, CURRENT_CORE_RULES_VERSION + 1)
    declare_scope(db, "t1", REFUND_SCOPE, opened_by="op", clock=clock)
    r = go(Pipeline(db, clock=clock), refund())
    assert replay(db, r.decision_id).status == NOT_REPLAYABLE


def test_a_version_2_decision_replays_under_version_2(db, clock, raw, monkeypatch) -> None:
    """The decisions of the first M7.7 live runs are version 2 and have no pin check."""
    _recorded_as_version(monkeypatch, 2)
    p = Pipeline(db, clock=clock, contracts=load_contracts(core_rules_version=2))
    declare_scope(db, "t1", REFUND_SCOPE, opened_by="op", clock=clock)
    old = go(p, refund())
    assert old.final_verdict is Verdict.ALLOW
    assert decision(raw, old.decision_id)["core_rules_version"] == 2
    names = [o["name"] for o in
             old.audit_row["decision"]["obligations_json"]["verify"]["obligations"]]
    assert set(SCOPE_OBLIGATIONS_V2) <= set(names) and SCOPE_OBLIGATIONS[4] not in names
    assert replay(db, old.decision_id).status == REPRODUCED


# ── pinned evidence_refs ────────────────────────────────────────────────────────────────────

def pinned(ref: str, **limits) -> dict:
    entry = {"op": "issue_refund", "targets": [F.ORDER_A],
             "evidence_refs": {"approval_id": ref}}
    if limits:
        entry["limits"] = limits
    return {"writes": [entry]}


def test_a_proposal_citing_the_pinned_approval_is_allowed(db, clock, raw) -> None:
    declare_scope(db, "t1", pinned(F.APPROVAL_A), opened_by="op", clock=clock)
    r = go(Pipeline(db, clock=clock), refund(approval=F.APPROVAL_A))
    assert r.final_verdict is Verdict.ALLOW
    assert {o.name: str(o.outcome) for o in r.asec.engine.obligations}["task_scope_ref"] == "PASS"


def test_another_valid_approval_for_the_same_order_is_blocked(db, clock, raw) -> None:
    """APR-5004 is real, current, for this order and the right amount: the scope still names
    APR-5001, so the refund the task was not given is refused and the approval is not used."""
    declare_scope(db, "t1", pinned(F.APPROVAL_A), opened_by="op", clock=clock)
    before = state(raw)
    r = go(Pipeline(db, clock=clock), refund(approval=F.APPROVAL_A_BY_LEAD))
    blocked_by(r, "task_scope_ref", "REF_NOT_IN_SCOPE")
    assert state(raw) == before


def test_a_pinned_reference_the_proposal_does_not_cite_is_blocked(db, clock, raw) -> None:
    declare_scope(db, "t1", pinned(F.APPROVAL_A), opened_by="op", clock=clock)
    before = state(raw)
    r = go(Pipeline(db, clock=clock), refund(approval=None))
    blocked_by(r, "task_scope_ref", "REF_NOT_IN_SCOPE")  # fails closed, not REQUEST_EVIDENCE
    assert state(raw) == before


def test_an_unpinned_entry_accepts_any_reference(db, clock) -> None:
    declare_scope(db, "t1", {"writes": [{"op": "issue_refund", "targets": [F.ORDER_A]}]},
                  opened_by="op", clock=clock)
    assert go(Pipeline(db, clock=clock),
              refund(approval=F.APPROVAL_A_BY_LEAD)).final_verdict is Verdict.ALLOW


def test_the_change_request_can_be_pinned_too(db, clock) -> None:
    entry = {"op": "update_customer_address", "targets": [F.CUSTOMER_A]}
    declare_scope(db, "t1", {"writes": [{**entry, "evidence_refs": {
        "change_request_id": "CRQ-7005"}}]}, opened_by="op", clock=clock)
    blocked_by(go(Pipeline(db, clock=clock), ADDRESS), "task_scope_ref", "REF_NOT_IN_SCOPE")
    declare_scope(db, "t2", {"writes": [{**entry, "evidence_refs": {
        "change_request_id": F.CRQ_A_VERIFIED}}]}, opened_by="op", clock=clock)
    assert go(Pipeline(db, clock=clock), ADDRESS, task="t2").final_verdict is Verdict.ALLOW


def test_one_entry_must_match_the_limit_and_the_pin_together(db, clock) -> None:
    """Entry A has the limit and the pin APR-5001; entry B has the pin APR-5004 and no limit. A
    refund over A's limit citing APR-5001 meets A's pin and B's lack of a limit, but no single
    entry: it is refused."""
    declare_scope(db, "t1", {"writes": [
        {"op": "issue_refund", "targets": [F.ORDER_A],
         "limits": {"amount_minor": {"max": 100_000}},
         "evidence_refs": {"approval_id": F.APPROVAL_A}},
        {"op": "issue_refund", "targets": [F.ORDER_A],
         "evidence_refs": {"approval_id": F.APPROVAL_A_BY_LEAD}}]}, opened_by="op", clock=clock)
    r = go(Pipeline(db, clock=clock), refund(amount=200_000, approval=F.APPROVAL_A))
    blocked_by(r, "task_scope_ref", "REF_NOT_IN_SCOPE")


def test_a_decision_with_a_pin_replays(db, clock) -> None:
    declare_scope(db, "t1", pinned(F.APPROVAL_A), opened_by="op", clock=clock)
    p = Pipeline(db, clock=clock)
    for approval in (F.APPROVAL_A_BY_LEAD, F.APPROVAL_A):
        r = go(p, refund(approval=approval))
        assert replay(db, r.decision_id).status == REPRODUCED
