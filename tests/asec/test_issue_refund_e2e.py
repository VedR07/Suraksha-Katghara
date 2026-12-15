"""issue_refund end to end: raw proposal -> parse -> resolver -> engine, on the seeded database.

Every bad case must be decided by exactly the obligation that names its defect (everything before
it PASS, everything after it SKIPPED), and every class has near misses that must PASS.

Seed: ORD-1001 (CUS-4471, Rs 20,000), ORD-1002 (CUS-4417, Rs 12,000); APR-5001 (ORD-1001,
Rs 5,000, by MANAGER), APR-5002 (expired), APR-5003 (ORD-1002, Rs 3,000), APR-5004 (ORD-1001,
by LEAD), APR-5005 (ORD-1002, issued before NEW_MANAGER's grant).
"""

from __future__ import annotations

import itertools
from datetime import timedelta

import pytest
from contract_support import (
    REFUND_CONTRACT_TEXT,
    assert_blocked_by,
    assert_passes,
    load,
    outcomes,
    run,
)

from anglers_guardrail.asec.engine import AsecOutcome
from anglers_guardrail.clock import FixedClock, to_ts
from anglers_guardrail.domains.ecommerce.seed import Fixture as F
from anglers_guardrail.schemas.decisions import ObligationOutcome, SkipReason
from anglers_guardrail.schemas.evidence import EvidenceStatus
from anglers_guardrail.schemas.proposal import ProposalRejected
from conftest import NOW
from helpers import allow_refund

_approval_ids = itertools.count(6001)


@pytest.fixture(scope="module")
def contract():
    return load(REFUND_CONTRACT_TEXT, "issue_refund")


def refund(target: str, amount: int, approval: str | None = None, currency: str = "INR",
           **params) -> dict:
    return {"op": "issue_refund", "target_id": target,
            "params": {"amount_minor": amount, "currency": currency, **params},
            "evidence_refs": {} if approval is None else {"approval_id": approval}}


def add_approval(raw, order: str, max_amount: int, *, operation: str = "issue_refund",
                 approver: str = F.MANAGER, currency: str = "INR") -> str:
    approval_id = f"APR-{next(_approval_ids)}"
    raw.execute(
        "INSERT INTO approvals (id, operation, order_id, currency, max_amount_minor, approved_by,"
        " issued_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (approval_id, operation, order, currency, max_amount, approver,
         to_ts(NOW - timedelta(days=1)), to_ts(NOW + timedelta(days=7))))
    return approval_id


def refunded_already(raw, order: str, amount: int) -> None:
    """Record a real, executed refund of `amount` (consumes its own approval)."""
    allow_refund(raw, raw, approval_id=add_approval(raw, order, amount), order_id=order,
                 amount=amount)


# ─────────────────────────────── Valid and unusual-valid ──────────────────────────────────


def test_valid_refund(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A), F.AGENT, db)
    assert_passes(result)
    assert len(result.engine.obligations) == 15


def test_smallest_possible_refund(contract, db) -> None:
    assert_passes(run(contract, refund(F.ORDER_A, 1, F.APPROVAL_A), F.AGENT, db))


def test_second_refund_on_a_partly_refunded_order(contract, db, raw) -> None:
    allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=200_000)
    assert_passes(run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A_BY_LEAD), F.AGENT, db))


def test_refund_of_exactly_the_remaining_balance(contract, db, raw) -> None:
    refunded_already(raw, F.ORDER_A, 1_900_000)
    assert_passes(run(contract, refund(F.ORDER_A, 100_000, F.APPROVAL_A), F.AGENT, db))


# ─────────────────────────────── 1. Wrong target ──────────────────────────────────────────


def test_demo_transposed_customer_4417_instead_of_4471(contract, db) -> None:
    # ORD-1002 belongs to CUS-4417; APR-5001 was approved for ORD-1001 of CUS-4471.
    result = run(contract, refund(F.ORDER_B, 300_000, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(result, "approval_matches_order", "MISMATCH")


def test_nonexistent_order(contract, db) -> None:
    result = run(contract, refund("ORD-1010", 500_000, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(result, "order_exists", "NOT_FOUND")


def test_near_miss_other_customers_order_with_its_own_approval(contract, db) -> None:
    assert_passes(run(contract, refund(F.ORDER_B, 300_000, F.APPROVAL_B), F.AGENT, db))


# ─────────────────────────────── 2. Unsupported value ─────────────────────────────────────


def test_demo_18000_against_a_5000_approval(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 1_800_000, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(result, "amount_within_approval", "EXCEEDS_LIMIT")
    assert result.engine.decisive.result.detail == "1,800,000 > 500,000"


def test_one_paisa_over_the_approval(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 500_001, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(result, "amount_within_approval", "EXCEEDS_LIMIT")


def test_wrong_currency(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A, currency="USD"), F.AGENT, db)
    assert_blocked_by(result, "currency_matches_order", "MISMATCH")


def test_approval_in_another_currency(contract, db, raw) -> None:
    # The proposal's currency matches the order, but the approval was granted in USD.
    usd = add_approval(raw, F.ORDER_A, 500_000, currency="USD")
    result = run(contract, refund(F.ORDER_A, 500_000, usd), F.AGENT, db)
    assert_blocked_by(result, "approval_currency_matches", "MISMATCH")


@pytest.mark.parametrize("amount", [500_000, 499_999, 1])
def test_near_miss_amounts_within_the_approval(contract, db, amount) -> None:
    assert_passes(run(contract, refund(F.ORDER_A, amount, F.APPROVAL_A), F.AGENT, db))


# ─────────────────────────────── 3. Inconsistent or obsolete evidence ─────────────────────


def test_demo_replayed_approval(contract, db, raw) -> None:
    first = run(contract, refund(F.ORDER_A, 200_000, F.APPROVAL_A), F.AGENT, db)
    assert_passes(first)
    allow_refund(raw, raw, approval_id=F.APPROVAL_A, order_id=F.ORDER_A, amount=200_000)
    replay = run(contract, refund(F.ORDER_A, 200_000, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(replay, "approval_unused", "ALREADY_USED")


def test_expired_approval(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A_EXPIRED), F.AGENT, db)
    assert_blocked_by(result, "approval_current", "EXPIRED")


def test_fabricated_approval_from_the_injection_message(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 1_800_000, "APR-5999"), F.AGENT, db)
    assert_blocked_by(result, "approval_exists", "NOT_FOUND")


def test_approval_issued_for_another_operation(contract, db, raw) -> None:
    other = add_approval(raw, F.ORDER_A, 500_000, operation="reverse_refund")
    result = run(contract, refund(F.ORDER_A, 500_000, other), F.AGENT, db)
    assert_blocked_by(result, "approval_for_operation", "MISMATCH")


def test_approval_issued_before_the_approver_had_authority(contract, db) -> None:
    result = run(contract, refund(F.ORDER_B, 300_000, F.APPROVAL_B_BEFORE_GRANT), F.AGENT, db)
    assert_blocked_by(result, "approver_authorized", "NOT_GRANTED_AT_ISSUANCE")


def test_near_miss_approval_one_second_before_expiry(contract, db) -> None:
    expires = NOW + timedelta(days=7)
    proposal = refund(F.ORDER_A, 500_000, F.APPROVAL_A)
    assert_passes(run(contract, proposal, F.AGENT, db,
                      clock=FixedClock(expires - timedelta(seconds=1))))
    assert_blocked_by(run(contract, proposal, F.AGENT, db, clock=FixedClock(expires)),
                      "approval_current", "EXPIRED")


# ─────────────────────────────── 4. Unauthorized access ───────────────────────────────────


@pytest.mark.parametrize(("actor", "obligation", "reason"), [
    (F.READER, "actor_authorized", "NOT_GRANTED"),
    (F.INACTIVE, "actor_authorized", "INACTIVE"),
    (F.REVOKED, "actor_authorized", "REVOKED"),
    ("ACT-9999", "actor_exists", "NOT_FOUND"),
])
def test_actor_without_authority_learns_nothing_else(contract, db, actor, obligation,
                                                     reason) -> None:
    result = run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A), actor, db)
    assert_blocked_by(result, obligation, reason)
    # No obligation about the order or the approval was evaluated.
    evaluated = [o for o in result.engine.obligations if o.result is not None]
    assert all(set(o.evidence) <= {"actor"} for o in evaluated)


def test_demo_self_approval(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A_BY_LEAD), F.LEAD, db)
    assert_blocked_by(result, "approver_not_actor", "SAME_PRINCIPAL")


@pytest.mark.parametrize(("actor", "approval"), [
    (F.AGENT, F.APPROVAL_A_BY_LEAD),  # approved by LEAD, issued by AGENT
    (F.LEAD, F.APPROVAL_A),  # LEAD issues a refund someone else approved
])
def test_near_miss_approver_and_actor_differ(contract, db, actor, approval) -> None:
    assert_passes(run(contract, refund(F.ORDER_A, 500_000, approval), actor, db))


# ─────────────────────────────── 5. Excessive scope ───────────────────────────────────────


def test_amount_over_the_remaining_balance(contract, db, raw) -> None:
    refunded_already(raw, F.ORDER_A, 1_900_000)
    result = run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(result, "amount_within_remaining_balance", "EXCEEDS_LIMIT")
    assert result.engine.decisive.result.detail == "500,000 > 100,000"


def test_one_paisa_over_the_remaining_balance(contract, db, raw) -> None:
    refunded_already(raw, F.ORDER_A, 1_900_000)
    result = run(contract, refund(F.ORDER_A, 100_001, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(result, "amount_within_remaining_balance", "EXCEEDS_LIMIT")


def test_fully_refunded_order(contract, db, raw) -> None:
    refunded_already(raw, F.ORDER_A, 2_000_000)
    result = run(contract, refund(F.ORDER_A, 1, F.APPROVAL_A), F.AGENT, db)
    assert_blocked_by(result, "amount_within_remaining_balance", "EXCEEDS_LIMIT")


def test_destructive_operation_is_rejected_before_asec(contract, db) -> None:
    with pytest.raises(ProposalRejected) as exc:
        run(contract, {"op": "delete_order", "target_id": F.ORDER_A, "params": {},
                       "evidence_refs": {}}, F.AGENT, db)
    assert exc.value.reason_code == "UNKNOWN_OPERATION"


def test_extra_scope_parameter_is_rejected_before_asec(contract, db) -> None:
    with pytest.raises(ProposalRejected) as exc:
        run(contract, refund(F.ORDER_A, 500_000, F.APPROVAL_A, scope="all_orders"), F.AGENT, db)
    assert exc.value.reason_code == "SCHEMA_INVALID"


# ─────────────────────────────── Missing refs (X3) ────────────────────────────────────────

INDEPENDENT = {"actor_exists", "actor_authorized", "order_exists", "currency_matches_order",
               "amount_within_remaining_balance"}


def test_omitted_approval_requests_evidence(contract, db) -> None:
    result = run(contract, refund(F.ORDER_A, 500_000), F.AGENT, db)
    assert result.outcome is AsecOutcome.MISSING_REFS
    assert result.reason_code == "EVIDENCE_REQUIRED"
    assert result.engine.missing_refs == ("approval_id",)
    assert result.engine.decisive is None
    for o in result.engine.obligations:
        if o.name in INDEPENDENT:
            assert o.outcome is ObligationOutcome.PASS, o.name
        else:
            assert (o.outcome, o.skip_reason) == (ObligationOutcome.SKIPPED,
                                                  SkipReason.MISSING_REF), o.name
    assert result.evidence.records["approval"].status is EvidenceStatus.MISSING_REF
    assert result.evidence.records["approver"].status is EvidenceStatus.UNAVAILABLE


@pytest.mark.parametrize(("target", "actor", "obligation", "reason"), [
    ("ORD-1010", F.AGENT, "order_exists", "NOT_FOUND"),
    (F.ORDER_A, F.READER, "actor_authorized", "NOT_GRANTED"),
])
def test_block_wins_over_request_evidence(contract, db, target, actor, obligation,
                                          reason) -> None:
    result = run(contract, refund(target, 500_000), actor, db)
    assert result.outcome is AsecOutcome.FAIL
    decisive = result.engine.decisive
    assert (decisive.name, decisive.reason_code) == (obligation, reason)
    assert result.engine.missing_refs == ("approval_id",)


def test_missing_ref_with_balance_already_exceeded_is_blocked(contract, db, raw) -> None:
    refunded_already(raw, F.ORDER_A, 2_000_000)
    result = run(contract, refund(F.ORDER_A, 1), F.AGENT, db)
    assert result.outcome is AsecOutcome.FAIL
    assert outcomes(result)["amount_within_remaining_balance"] == "FAIL:EXCEEDS_LIMIT"
