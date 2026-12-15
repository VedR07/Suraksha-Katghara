"""Engine: deterministic replay from a stored bundle, fail-closed handling of predicate and engine
bugs, the PASS invariant, and the trusted clock read exactly once."""

from __future__ import annotations

import dataclasses
import json
from datetime import datetime, timedelta

import pytest
from contract_support import REFUND_CONTRACT_TEXT, REGISTRY, load, run

from anglers_guardrail.asec import predicates
from anglers_guardrail.asec import verify as verify_module
from anglers_guardrail.asec.engine import ENGINE_INVARIANT, AsecOutcome, evaluate
from anglers_guardrail.asec.predicates import EvalContext
from anglers_guardrail.asec.verify import verify
from anglers_guardrail.clock import FixedClock, to_ts
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.evidence.resolver import resolve
from anglers_guardrail.schemas.decisions import ObligationOutcome, SkipReason
from anglers_guardrail.schemas.evidence import EvidenceBundle, EvidenceRecord
from anglers_guardrail.schemas.proposal import parse_proposal
from conftest import NOW
from helpers import allow_refund


@pytest.fixture(scope="module")
def contract():
    return load(REFUND_CONTRACT_TEXT, "issue_refund")


def proposal_dict(target=F.ORDER_A, amount=500_000, approval: str | None = F.APPROVAL_A):
    return {"op": "issue_refund", "target_id": target,
            "params": {"amount_minor": amount, "currency": "INR"},
            "evidence_refs": {} if approval is None else {"approval_id": approval}}


def parsed(**kw):
    return parse_proposal(json.dumps(proposal_dict(**kw)), registry=REGISTRY)


# ─────────────────────────────── Replay ───────────────────────────────────────────────────


@pytest.mark.parametrize(("kw", "expected"), [
    ({}, AsecOutcome.PASS),
    ({"amount": 1_800_000}, AsecOutcome.FAIL),
    ({"approval": None}, AsecOutcome.MISSING_REFS),
    ({"target": F.ORDER_B}, AsecOutcome.FAIL),
])
def test_replay_from_the_stored_bundle_is_identical(contract, db, kw, expected) -> None:
    proposal = parsed(**kw)
    bundle = resolve(contract, proposal, actor_id=F.AGENT, db_path=db)
    original = evaluate(contract, proposal, bundle, EvalContext(NOW))
    assert original.outcome is expected

    stored = json.loads(bundle.dumps())  # what the audit row would hold
    replayed = evaluate(contract, proposal, EvidenceBundle.from_json(stored), EvalContext(NOW))
    assert replayed == original
    assert json.dumps(replayed.to_json(), sort_keys=True) == \
        json.dumps(original.to_json(), sort_keys=True)
    assert EvidenceBundle.from_json(stored).dumps() == bundle.dumps()


def test_replay_ignores_later_database_changes(contract, db, raw) -> None:
    proposal = parsed()
    bundle = resolve(contract, proposal, actor_id=F.AGENT, db_path=db)
    original = evaluate(contract, proposal, bundle, EvalContext(NOW))
    allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=500_000)
    again = evaluate(contract, proposal, EvidenceBundle.from_json(json.loads(bundle.dumps())),
                     EvalContext(NOW))
    assert again == original and again.outcome is AsecOutcome.PASS


def test_bundle_from_json_is_strict() -> None:
    with pytest.raises(ValueError):
        EvidenceBundle.from_json({"records": [], "read_set": [], "extra": 1})
    with pytest.raises(ValueError):
        EvidenceBundle.from_json({"records": [{"name": "x"}], "read_set": []})


# ─────────────────────────────── Fail closed ──────────────────────────────────────────────


def test_predicate_exception_is_undecidable_and_evaluation_continues(contract, db,
                                                                     monkeypatch) -> None:
    def boom(ctx, **kwargs):
        raise RuntimeError("bug")

    spec = predicates.PREDICATES["distinct_from"]
    monkeypatch.setitem(predicates.PREDICATES, "distinct_from",
                        dataclasses.replace(spec, func=boom))
    result = run(contract, proposal_dict(), F.AGENT, db)
    assert result.outcome is AsecOutcome.UNDECIDABLE
    assert result.reason_code == "OBLIGATION_UNDECIDABLE"
    decisive = result.engine.decisive
    assert (decisive.name, decisive.reason_code) == ("approver_not_actor", "PREDICATE_ERROR")
    later = [o for o in result.engine.obligations if o.index > decisive.index]
    assert later and all(o.outcome is ObligationOutcome.PASS for o in later)


def test_fail_after_undecidable_still_wins(contract, db, monkeypatch) -> None:
    def boom(ctx, **kwargs):
        raise RuntimeError("bug")

    spec = predicates.PREDICATES["distinct_from"]
    monkeypatch.setitem(predicates.PREDICATES, "distinct_from",
                        dataclasses.replace(spec, func=boom))
    result = run(contract, proposal_dict(amount=1_800_000), F.AGENT, db)
    assert result.outcome is AsecOutcome.FAIL
    assert result.engine.decisive.name == "amount_within_approval"


def test_engine_exception_is_an_engine_error(contract, db, monkeypatch) -> None:
    def broken(*args, **kwargs):
        raise RuntimeError("engine bug")

    monkeypatch.setattr(verify_module, "evaluate", broken)
    result = run(contract, proposal_dict(), F.AGENT, db)
    assert (result.outcome, result.reason_code) == (AsecOutcome.ERROR, "ENGINE_ERROR")
    assert result.engine is None
    assert result.evidence is not None  # kept for the audit row


def test_operation_mismatch_is_an_engine_error(contract, db) -> None:
    address_like = dataclasses.replace(parsed(), op="update_customer_address")
    result = verify(contract, address_like, actor_id=F.AGENT, db_path=db, clock=FixedClock(NOW))
    assert (result.outcome, result.reason_code) == (AsecOutcome.ERROR, "ENGINE_ERROR")


def test_row_missing_a_column_is_arg_unresolved(contract, db) -> None:
    proposal = parsed()
    bundle = resolve(contract, proposal, actor_id=F.AGENT, db_path=db)
    approval = bundle.records["approval"]
    row = {k: v for k, v in approval.row.items() if k != "max_amount_minor"}
    records = dict(bundle.records)
    records["approval"] = EvidenceRecord(approval.name, approval.table, approval.status,
                                         approval.key, row, approval.permissions)
    result = evaluate(contract, proposal, EvidenceBundle(records, bundle.read_set),
                      EvalContext(NOW))
    assert result.outcome is AsecOutcome.UNDECIDABLE
    assert (result.decisive.name, result.decisive.reason_code) == ("amount_within_approval",
                                                                   "ARG_UNRESOLVED")


def test_contract_without_obligations_never_passes(contract, db) -> None:
    empty = dataclasses.replace(contract, obligations=())
    proposal = parsed()
    bundle = resolve(contract, proposal, actor_id=F.AGENT, db_path=db)
    result = evaluate(empty, proposal, bundle, EvalContext(NOW))
    assert result.outcome is AsecOutcome.UNDECIDABLE
    assert result.detail == ENGINE_INVARIANT


def test_skipped_obligation_without_missing_ref_never_passes(contract, db) -> None:
    """If an obligation is skipped for a missing ref the proposal does not have missing, the
    result is not PASS: the invariant check catches the inconsistency."""
    proposal = parsed(approval=None)
    bundle = resolve(contract, proposal, actor_id=F.AGENT, db_path=db)
    lying = dataclasses.replace(proposal, missing_refs=frozenset())
    # The proposal now claims nothing is missing, but the approval was never fetched.
    result = evaluate(contract, lying, bundle, EvalContext(NOW))
    assert result.outcome is not AsecOutcome.PASS


# ─────────────────────────────── Clock ────────────────────────────────────────────────────


class CountingClock:
    def __init__(self, at: datetime) -> None:
        self.at, self.calls = at, 0

    def now(self) -> datetime:
        self.calls += 1
        self.at += timedelta(seconds=1)  # a clock that moves on every read
        return self.at


def test_clock_is_read_exactly_once(contract, db) -> None:
    clock = CountingClock(NOW)
    result = verify(contract, parsed(), actor_id=F.AGENT, db_path=db, clock=clock)
    assert clock.calls == 1
    assert result.outcome is AsecOutcome.PASS
    assert result.engine.evaluated_at == to_ts(clock.at)


def test_naive_clock_is_undecidable(contract, db) -> None:
    class NaiveClock:
        def now(self) -> datetime:
            return NOW.replace(tzinfo=None)

    result = verify(contract, parsed(), actor_id=F.AGENT, db_path=db, clock=NaiveClock())
    assert result.outcome is AsecOutcome.UNDECIDABLE
    assert result.engine.evaluated_at == "invalid-clock"
    reasons = {o.reason_code for o in result.engine.obligations
               if o.outcome is ObligationOutcome.UNDECIDABLE}
    assert reasons == {"BAD_CLOCK"}


def test_skips_are_labelled(contract, db) -> None:
    after_fail = run(contract, proposal_dict(target="ORD-1010"), F.AGENT, db)
    missing = run(contract, proposal_dict(approval=None), F.AGENT, db)
    assert {o.skip_reason for o in after_fail.engine.obligations
            if o.outcome is ObligationOutcome.SKIPPED} == {SkipReason.AFTER_FAIL}
    assert {o.skip_reason for o in missing.engine.obligations
            if o.outcome is ObligationOutcome.SKIPPED} == {SkipReason.MISSING_REF}
