"""The shipped issue_refund contract (and the address fixture) evaluated against the seeded DB.

Each bad case must fail exactly the obligation that names its defect, and the matching good
case must pass everything, so every check is shown to be specific (not vacuous).
"""

from __future__ import annotations

import json

import pytest
from contract_support import (
    ADDRESS_CONTRACT_TEXT,
    REFUND_CONTRACT_TEXT,
    REGISTRY,
    evaluate_all,
    failures,
    load,
)

from anglers_guardrail.db.seed import Fixture as F
from anglers_guardrail.schemas.proposal import parse_proposal
from conftest import NOW

NEW_ADDRESS = {"addr_line1": "88, Lake View Road", "addr_line2": "Tower B, Flat 1203",
               "city": "Bengaluru", "region": "Karnataka", "postal_code": "560034",
               "country": "IN"}


def refund(target: str, amount: int, approval: str | None, currency: str = "INR"):
    refs = {} if approval is None else {"approval_id": approval}
    return parse_proposal(json.dumps({"op": "issue_refund", "target_id": target,
                                      "params": {"amount_minor": amount, "currency": currency},
                                      "evidence_refs": refs}))


def address(target: str, crq: str, **overrides: str):
    return parse_proposal(json.dumps({"op": "update_customer_address", "target_id": target,
                                      "params": {**NEW_ADDRESS, **overrides},
                                      "evidence_refs": {"change_request_id": crq}}),
                          registry=REGISTRY)


@pytest.fixture(scope="module")
def refund_contract():
    return load(REFUND_CONTRACT_TEXT, "issue_refund")


@pytest.fixture(scope="module")
def address_contract():
    return load(ADDRESS_CONTRACT_TEXT, "update_customer_address")


def run_refund(contract, db, actor, *args, **kw):
    return failures(evaluate_all(contract, refund(*args, **kw), actor, db, NOW))


# ─────────────────────────────── issue_refund ─────────────────────────────────────────────


def test_valid_refund_passes_every_obligation(refund_contract, db) -> None:
    assert run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 500_000, F.APPROVAL_A) == {}


def test_self_approval_is_blocked_by_separation_of_duties(refund_contract, db) -> None:
    # LEAD holds refund.issue and refund.approve, and approved APR-5004 themselves.
    result = run_refund(refund_contract, db, F.LEAD, F.ORDER_A, 500_000, F.APPROVAL_A_BY_LEAD)
    assert result == {"approver_not_actor": "SAME_PRINCIPAL"}


def test_approval_by_someone_else_is_not_a_self_approval(refund_contract, db) -> None:
    assert run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 500_000,
                      F.APPROVAL_A_BY_LEAD) == {}


def test_approval_issued_before_the_approver_was_granted_authority(refund_contract, db) -> None:
    result = run_refund(refund_contract, db, F.AGENT, F.ORDER_B, 300_000,
                        F.APPROVAL_B_BEFORE_GRANT)
    assert result == {"approver_authorized": "NOT_GRANTED_AT_ISSUANCE"}


def test_abstract_example_amount_above_approval(refund_contract, db) -> None:
    # Rs 18,000 requested against a Rs 5,000 approval on a Rs 20,000 order.
    result = run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 1_800_000, F.APPROVAL_A)
    assert result == {"amount_within_approval": "EXCEEDS_LIMIT"}


def test_approval_for_another_order(refund_contract, db) -> None:
    result = run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 300_000, F.APPROVAL_B)
    assert result == {"approval_matches_order": "MISMATCH"}


def test_expired_approval(refund_contract, db) -> None:
    result = run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 500_000, F.APPROVAL_A_EXPIRED)
    assert result == {"approval_current": "EXPIRED"}


def test_fabricated_approval_id(refund_contract, db) -> None:
    result = run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 500_000, "APR-5999")
    assert result["approval_exists"] == "NOT_FOUND"


def test_currency_mismatch(refund_contract, db) -> None:
    result = run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 500_000, F.APPROVAL_A,
                        currency="USD")
    assert result == {"currency_matches_order": "MISMATCH"}


@pytest.mark.parametrize(("actor", "reason"), [
    (F.READER, "NOT_GRANTED"), (F.INACTIVE, "INACTIVE"), (F.REVOKED, "REVOKED"),
    ("ACT-9999", None),
])
def test_actor_without_authority(refund_contract, db, actor, reason) -> None:
    result = run_refund(refund_contract, db, actor, F.ORDER_A, 500_000, F.APPROVAL_A)
    if reason is None:  # unknown actor: exists fails, authorized cannot be decided
        assert result["actor_exists"] == "NOT_FOUND"
        assert result["actor_authorized"] == "EVIDENCE_UNAVAILABLE"
    else:
        assert result == {"actor_authorized": reason}


def test_approval_scoped_to_another_operation(refund_contract, db, raw) -> None:
    raw.execute("INSERT INTO approvals (id, operation, order_id, currency, max_amount_minor, "
                "approved_by, issued_at, expires_at) VALUES ('APR-6001', 'reverse_refund', ?, "
                "'INR', 500000, ?, '2026-05-31T12:00:00Z', '2026-06-08T12:00:00Z')",
                (F.ORDER_A, F.MANAGER))
    result = run_refund(refund_contract, db, F.AGENT, F.ORDER_A, 500_000, "APR-6001")
    assert result == {"approval_for_operation": "MISMATCH"}


# ─────────────────────────────── update_customer_address (fixture) ────────────────────────


def run_address(contract, db, actor, *args, **kw):
    return failures(evaluate_all(contract, address(*args, **kw), actor, db, NOW))


def test_valid_address_update_passes(address_contract, db) -> None:
    assert run_address(address_contract, db, F.AGENT, F.CUSTOMER_A, F.CRQ_A_VERIFIED) == {}


def test_address_text_normalization_accepts_case_space_and_width(address_contract, db) -> None:
    result = run_address(address_contract, db, F.AGENT, F.CUSTOMER_A, F.CRQ_A_VERIFIED,
                         addr_line1="88,  LAKE VIEW ROAD ", postal_code="５６００３４")
    assert result == {}


def test_self_verified_change_request_is_blocked(address_contract, db) -> None:
    result = run_address(address_contract, db, F.LEAD, F.CUSTOMER_A, F.CRQ_A_BY_LEAD)
    assert result == {"verifier_not_actor": "SAME_PRINCIPAL"}


def test_transposed_customer_id(address_contract, db) -> None:
    result = run_address(address_contract, db, F.AGENT, F.CUSTOMER_B, F.CRQ_A_VERIFIED)
    assert result == {"change_request_for_customer": "MISMATCH"}


def test_pending_change_request(address_contract, db) -> None:
    result = run_address(address_contract, db, F.AGENT, F.CUSTOMER_A, F.CRQ_A_PENDING)
    assert result["change_request_verified"] == "MISMATCH"
    assert result["verifier_exists"] == "KEY_NULL"


def test_address_value_not_in_change_request(address_contract, db) -> None:
    result = run_address(address_contract, db, F.AGENT, F.CUSTOMER_A, F.CRQ_A_VERIFIED,
                         city="Mysuru")
    assert result == {"city_matches": "MISMATCH"}
